// Kring: locked loader, version 3. Only serves code that is signed with the Kring release key
// (release.json + release.sig, produced on the developer's machine by tool/sign_web.dart). A compromised
// server therefore cannot inject its own JavaScript or HTML into the dashboard origin to steal keys:
// - every file in the manifest is hashed (SHA-256) before it is served, also on every cache hit: Cache Storage is
//   writable by any code that ever ran on this origin (first visit, hard reload), so it is never trusted by itself;
// - the manifest is kept together with its signature and re-verified whenever the worker starts; a planted or
//   unsigned manifest in the cache counts as none (audit 2026-12, HT2-11);
// - a new manifest only counts with a valid signature and a newer build date (no rollback to an older,
//   vulnerable release), and a fresh install never accepts a release older than MIN_BUILT or MAX_AGE_MS;
// - a release counts only if it ships this loader (SELF in its manifest): every release that does registers it, while
//   every older release registers the open /sw.js (HT2-12);
// - every navigation and every code destination (document, frame, script, worker, style, ...) is answered
//   only from the manifest, with a server redirect, or with a synthetic error page; this includes
//   /v1/, /geo/, /maps/ and /release.*, so the server can never run its own page on this origin;
// - only plain data requests (fetch/XHR, images, fonts) go to the server unchecked;
// - every response this worker produces carries fixed security headers (CSP, frame blocking, nosniff)
//   and a Content-Type derived from the file extension, never the one the server sent.
//
// MIGRATION RULE: never change the bytes of a published loader script. The page (guard.js) treats any
// update of the registered worker as an attack and wipes the keys. A new loader gets a new file name
// (sw-3.js, ...); the signed guard.js then unregisters the old registration and registers the new file.
// The original /sw.js must stay byte-identical for browsers that have not migrated yet, and every future release must
// keep shipping this file (SELF) unchanged.
//
// Version 3 differs from sw-2.js in the directory redirect, which always stays on this origin (sw-2.js turned //j into
// https://j/, audit 2026-12 HT-27), and in never trusting its own cache (HT2-11, HT2-12, see above). sw-2.js was never
// live; browsers that ran it migrate like those on sw.js.
'use strict';

const VERSION = 3;
const RELEASE_PK = 'L34MapRRKiR4kO9fOqjk4hZTHW0oUdhV4b5ff6vv5RE';
// localhost only (preview and tests): a test key
const DEV_PK = 'hZDn0L4rkhv8r-gTPNH-PYWyaJiZjWu3xe8PiUkknE4'; // seed in web/test/dev-release-seed.txt
// No release built before this loader existed is ever accepted (blocks rollback to releases with known holes). The last
// release that still registers /sw.js is live/20261215-1142, signed around 11:42 UTC; SELF below is the exact test.
const MIN_BUILT = '2026-12-15T12:00:00.000Z';
// The manifest name of this loader; a release without it predates this loader.
const SELF = 'sw-3.js';
// A fresh install refuses a release older than this: the server could otherwise hand new visitors an old
// signed release. Deploys re-sign the dashboard, so a live release is never this old.
const MAX_AGE_MS = 365 * 24 * 3600 * 1000;
const FILES = 'kring-files-v1';
// the signed manifest and its signature, as one entry; never the cache of sw.js/sw-2.js (kring-release-v1, unsigned)
const META = 'kring-release-v3';
const META_KEY = '/__kring/release';
const CODE = new Set(['document', 'iframe', 'frame', 'fencedframe', 'script', 'worker', 'sharedworker', 'serviceworker', 'style', 'object', 'embed',
  'manifest', 'audioworklet', 'paintworklet', 'xslt', 'json', 'webidentity']);
const DATA_PREFIXES = ['/v1/', '/geo/', '/maps/'];
const enc = new TextEncoder();
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; "
  + "img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; worker-src 'self'; object-src 'none'; frame-src 'none'; "
  + "frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
// Fixed security headers for everything this worker serves; never taken from the server (it could weaken them).
const SECURITY_HEADERS = {
  'content-security-policy': CSP,
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'cross-origin-opener-policy': 'same-origin',
  'x-robots-tag': 'noindex, nofollow',
};
const TYPES = {
  html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', mjs: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8',
  json: 'application/json', webmanifest: 'application/manifest+json', svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg',
  webp: 'image/webp', ico: 'image/x-icon', woff2: 'font/woff2', woff: 'font/woff', ttf: 'font/ttf', txt: 'text/plain; charset=utf-8', pbf: 'application/x-protobuf',
};

const b64d = (s) => {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const b64e = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** Headers for a file from the manifest: type from the extension only, plus the fixed security headers. */
function headersFor(path) {
  const ext = path.slice(path.lastIndexOf('.') + 1).toLowerCase();
  return new Headers({ ...SECURITY_HEADERS, 'content-type': TYPES[ext] || 'application/octet-stream' });
}

/** Synthetic error response (never the server's body); for navigations a small HTML page. */
function refuse(nav, status = 404, text = 'This page does not exist.') {
  const body = nav ? `<!doctype html><meta charset="utf-8"><title>Kring</title><p>${text}</p>` : '';
  return new Response(body, { status, headers: new Headers({ ...SECURITY_HEADERS, 'content-type': nav ? 'text/html; charset=utf-8' : 'text/plain; charset=utf-8' }) });
}

let current = null; // { text, sig, built, files }, verified

async function verifySig(text, sig) {
  const pks = [RELEASE_PK, ...(self.location.hostname === 'localhost' ? [DEV_PK] : [])];
  for (const pk of pks) {
    try {
      const key = await crypto.subtle.importKey('raw', b64d(pk), { name: 'Ed25519' }, false, ['verify']);
      if (await crypto.subtle.verify({ name: 'Ed25519' }, key, b64d(sig.trim()), enc.encode(`kring-web1|${text}`))) return true;
    } catch { /* try the next key */ }
  }
  return false;
}

/**
 * The release we serve, from the cache, with its signature checked again (the cache is writable from the page, HT2-11).
 * Anything unsigned, unreadable, from before MIN_BUILT or without this loader counts as no release.
 */
async function loadCurrent() {
  if (current) return current;
  const r = await (await caches.open(META)).match(META_KEY);
  if (r) {
    try {
      const { text, sig } = JSON.parse(await r.text());
      if (typeof text === 'string' && typeof sig === 'string' && (await verifySig(text, sig))) {
        const c = parse(text, sig);
        if (acceptable(c)) current = c;
      }
    } catch { /* unreadable: as if there were none */ }
  }
  return current;
}

function parse(text, sig) {
  const j = JSON.parse(text);
  if (j.v !== 1 || typeof j.files !== 'object' || j.files === null || typeof j.built !== 'string' || Number.isNaN(Date.parse(j.built))) throw new Error('manifest');
  return { text, sig, built: j.built, files: j.files };
}

/** A release made for this loader: built after MIN_BUILT and shipping this loader (HT2-12). */
const acceptable = (c) => c.built >= MIN_BUILT && Object.hasOwn(c.files, SELF) && typeof c.files[SELF] === 'string';

/** New manifest from the server: only with a valid signature and newer than what we have. */
async function checkUpdate() {
  const [m, s] = await Promise.all([
    fetch('/release.json', { cache: 'no-store' }),
    fetch('/release.sig', { cache: 'no-store' }),
  ]);
  if (!m.ok || !s.ok) throw new Error('no release');
  const text = await m.text();
  const sig = (await s.text()).trim();
  if (!(await verifySig(text, sig))) {
    // can happen in the middle of a deploy (release.json already new, .sig not yet):
    // keep the old, valid release; never anything unsigned
    throw new Error('signature does not match');
  }
  const next = parse(text, sig);
  if (!acceptable(next)) throw new Error('release older than this loader');
  const cur = await loadCurrent();
  if (cur && next.built <= cur.built) return cur; // never back to an older release
  if (!cur && Date.now() - Date.parse(next.built) > MAX_AGE_MS) throw new Error('release too old for a fresh install');
  await (await caches.open(META)).put(META_KEY, new Response(JSON.stringify({ text, sig })));
  current = next;
  // drop files that no longer belong to this release
  const keep = new Set(Object.entries(next.files).map(([p, h]) => `/${p}?h=${h}`));
  const files = await caches.open(FILES);
  for (const req of await files.keys()) {
    const u = new URL(req.url);
    if (!keep.has(u.pathname + u.search)) await files.delete(req);
  }
  if (cur) await broadcast({ t: 'kring-update', built: next.built });
  return next;
}

let lastCheck = 0;
async function maybeUpdate(force) {
  if (!force && Date.now() - lastCheck < 5 * 60 * 1000) return loadCurrent();
  lastCheck = Date.now();
  try {
    return await checkUpdate();
  } catch {
    return loadCurrent();
  }
}

async function broadcast(msg) {
  for (const c of await self.clients.matchAll({ includeUncontrolled: true })) c.postMessage(msg);
}

async function warn(what, path) {
  await broadcast({ t: 'kring-tamper', what, path: path || null });
}

/** Server path → name in the manifest (no leading slash; directories → index.html). */
function manifestPath(url, files) {
  let p;
  try {
    p = decodeURIComponent(url.pathname).replace(/^\/+/, '');
  } catch {
    return null;
  }
  if (p === '' || p.endsWith('/')) p += 'index.html';
  if (Object.hasOwn(files, p)) return p;
  if (Object.hasOwn(files, `${p}/index.html`)) return `${p}/index.html`;
  return null;
}

const digest = async (body) => b64e(await crypto.subtle.digest('SHA-256', body));

/**
 * File from the cache, or from the server, and in both cases only if the hash from the signed manifest matches. Never the
 * server's own error body. A cache entry that does not match was written by code outside this loader (HT2-11): it is
 * dropped, the page is warned, and the file is fetched and checked again.
 */
async function verified(path, hash, nav, retried = false) {
  const key = `/${path}?h=${hash}`;
  const files = await caches.open(FILES);
  const hit = await files.match(key);
  let cached = null;
  try {
    if (hit) cached = await hit.arrayBuffer();
  } catch {
    // unreadable after a storage error: drop it and fetch again, never an alarm (hertest3)
    await files.delete(key).catch(() => false);
  }
  if (cached) {
    // rebuild the response: entries cached by the first loader still carry the server's headers
    if ((await digest(cached)) === hash) return new Response(cached, { status: 200, headers: headersFor(path) });
    await files.delete(key);
    await warn('cache', path);
  }
  let r;
  try {
    r = await fetch(`/${path}`, { cache: 'no-store' });
  } catch {
    return refuse(nav, 503, 'Kring is offline. Try again in a moment.');
  }
  if (!r.ok) return refuse(nav, r.status === 404 ? 404 : 503, 'Kring could not load this page. Try again in a moment.');
  const body = await r.arrayBuffer();
  if ((await digest(body)) !== hash) {
    // a new release just went live? Then first fetch the new, signed manifest
    if (!retried) {
      const fresh = await maybeUpdate(true);
      const h = fresh?.files?.[path];
      if (h && h !== hash) return verified(path, h, nav, true);
    }
    // never served, so nothing to protect by wiping keys: a deploy in progress, a rollback or a hostile server must not
    // erase every pairing (hertest3). Only a poisoned cache above is proof of code on this origin and raises the alarm.
    await broadcast({ t: 'kring-mismatch', path });
    return refuse(nav, 503, 'Kring: this file does not match the signed release and is not loaded.');
  }
  const res = new Response(body, { status: 200, headers: headersFor(path) });
  // a full disk never blocks a verified file (hertest3): it is just not cached
  await files.put(key, res.clone()).catch(() => false);
  return res;
}

/** True for requests whose response the browser may execute or render as a page. */
const isCode = (req) => req.mode === 'navigate' || CODE.has(req.destination);

async function handle(event) {
  const req = event.request;
  const url = new URL(req.url);
  const nav = req.mode === 'navigate';
  const code = isCode(req);
  if (req.method !== 'GET' && req.method !== 'HEAD') return refuse(nav, 405, 'Kring does not accept this request.');
  const files = (await (nav ? maybeUpdate(false) : loadCurrent()))?.files;
  if (!files) {
    // no valid release (yet): data may go to the server, pages and code never unchecked
    return code ? refuse(nav, 503, 'Kring could not verify this version of the dashboard. Reload the page in a moment.') : fetch(req);
  }
  // admin host: the root redirects to /admin/
  if (nav && url.pathname === '/' && self.location.hostname.startsWith('controlcenter.')) return Response.redirect('/admin/', 302);
  const path = manifestPath(url, files);
  // a directory without its slash (/j): redirect, so relative paths in the page resolve (the #fragment stays). The
  // target is built from the manifest name on this origin, never from the request path (//j would be a host).
  if (path && nav && path.endsWith('/index.html') && !url.pathname.endsWith('/') && !url.pathname.endsWith('.html')) {
    return Response.redirect(`${self.location.origin}/${path.slice(0, -'index.html'.length)}${url.search}`, 302);
  }
  if (path) return verified(path, files[path], nav);
  if (code) {
    // only a server redirect may pass (e.g. /admin → /admin/); never the server's own HTML or code
    let r;
    try {
      r = await fetch(req, { redirect: 'manual' });
    } catch {
      return refuse(nav, 503, 'Kring is offline. Try again in a moment.');
    }
    if (nav && r.type === 'opaqueredirect') return r;
    return refuse(nav);
  }
  return fetch(req);
}

self.addEventListener('install', (event) => {
  // only install with a valid, signed release
  event.waitUntil(checkUpdate().then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // plain data requests to the API, tiles and maps go straight to the server; pages and code never do
  if (!isCode(req)) {
    if (req.method !== 'GET') return;
    if (DATA_PREFIXES.some((p) => url.pathname.startsWith(p))) return;
    if (url.pathname === '/release.json' || url.pathname === '/release.sig') return;
  }
  event.respondWith(handle(event));
});

self.addEventListener('message', (event) => {
  const d = event.data;
  if (d?.t === 'kring-check') event.waitUntil(maybeUpdate(true));
  // guard.js asks whether this loader is active and has a valid release
  if (d?.t === 'kring-status' && event.ports?.[0]) {
    event.waitUntil(loadCurrent().then((c) => event.ports[0].postMessage({ t: 'kring-status', v: VERSION, built: c?.built ?? null })));
  }
});
