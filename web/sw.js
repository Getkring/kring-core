// Kring: vergrendelde lader. Levert alleen code uit die met de releasesleutel
// van Kring is ondertekend (release.json + release.sig, gemaakt op de pc van
// de ontwikkelaar met tool/sign_web.dart). Een gehackte server kan zo geen
// eigen JavaScript in het dashboard zetten om sleutels te stelen:
// - elk bestand uit het manifest wordt nagerekend (sha256) voor het wordt
//   uitgeleverd, en daarna alleen uit de eigen cache gehaald;
// - een nieuw manifest telt alleen met een geldige handtekening en een
//   nieuwere bouwdatum (geen oude, kwetsbare versie terugzetten);
// - pagina's, scripts, stijlen en workers die niet in het manifest staan,
//   worden geweigerd (alleen doorverwijzingen van de server mogen door);
//   gegevens (API, kaarttegels, afbeeldingen) gaan gewoon naar de server.
//
// LET OP: dit bestand verandert nooit. De pagina beschouwt elke nieuwe
// service worker als aanval (sleutels wissen, rode waarschuwing), want de
// browser haalt sw.js zelf bij de server op en die kan niemand ondertekenen.
'use strict';

const RELEASE_PK = 'L34MapRRKiR4kO9fOqjk4hZTHW0oUdhV4b5ff6vv5RE';
// alleen op localhost (preview en tests): een testsleutel
const DEV_PK = 'hZDn0L4rkhv8r-gTPNH-PYWyaJiZjWu3xe8PiUkknE4'; // zaad in web/test/dev-release-seed.txt
const FILES = 'kring-files-v1';
const META = 'kring-release-v1';
const CODE = new Set(['document', 'iframe', 'frame', 'script', 'worker', 'sharedworker', 'serviceworker', 'style', 'object', 'embed', 'manifest', 'audioworklet', 'paintworklet', 'xslt']);
const enc = new TextEncoder();
// vaste beveiligingskoppen voor pagina's: niet die van de server (die zou ze kunnen afzwakken)
const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'x-robots-tag': 'noindex, nofollow',
};

const b64d = (s) => {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const b64e = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

let current = null; // { text, built, files }

async function verifySig(text, sig) {
  const pks = [RELEASE_PK, ...(self.location.hostname === 'localhost' ? [DEV_PK] : [])];
  for (const pk of pks) {
    try {
      const key = await crypto.subtle.importKey('raw', b64d(pk), { name: 'Ed25519' }, false, ['verify']);
      if (await crypto.subtle.verify({ name: 'Ed25519' }, key, b64d(sig.trim()), enc.encode(`kring-web1|${text}`))) return true;
    } catch { /* volgende sleutel */ }
  }
  return false;
}

async function loadCurrent() {
  if (current) return current;
  const r = await (await caches.open(META)).match('/__kring/release.json');
  if (r) current = parse(await r.text());
  return current;
}

function parse(text) {
  const j = JSON.parse(text);
  if (j.v !== 1 || typeof j.files !== 'object' || typeof j.built !== 'string') throw new Error('manifest');
  return { text, built: j.built, files: j.files };
}

/** Nieuw manifest van de server, alleen met een geldige handtekening en nieuwer dan wat we hebben. */
async function checkUpdate() {
  const [m, s] = await Promise.all([
    fetch('/release.json', { cache: 'no-store' }),
    fetch('/release.sig', { cache: 'no-store' }),
  ]);
  if (!m.ok || !s.ok) throw new Error('geen release');
  const text = await m.text();
  if (!(await verifySig(text, await s.text()))) {
    // kan gebeuren midden in een deploy (release.json al nieuw, .sig nog niet):
    // dan gewoon de oude, geldige versie houden; nooit iets ongetekends
    throw new Error('handtekening klopt niet');
  }
  const next = parse(text);
  const cur = await loadCurrent();
  if (cur && next.built <= cur.built) return cur; // nooit terug naar een oudere versie
  await (await caches.open(META)).put('/__kring/release.json', new Response(text));
  current = next;
  // bestanden die niet meer bij deze versie horen, weg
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

/** Pad op de server → naam in het manifest (zonder / vooraan, mappen → index.html). */
function manifestPath(url, files) {
  let p = decodeURIComponent(url.pathname).replace(/^\/+/, '');
  if (p === '' || p.endsWith('/')) p += 'index.html';
  if (files[p]) return p;
  if (files[`${p}/index.html`]) return `${p}/index.html`;
  return null;
}

/** Bestand uit de cache, of van de server en alleen als de hash klopt. */
async function verified(path, hash, retried = false) {
  const key = `/${path}?h=${hash}`;
  const files = await caches.open(FILES);
  const hit = await files.match(key);
  if (hit) return hit;
  const r = await fetch(`/${path}`, { cache: 'no-store' });
  if (!r.ok) return r;
  const body = await r.arrayBuffer();
  if (b64e(await crypto.subtle.digest('SHA-256', body)) !== hash) {
    // net een nieuwe versie live gezet? Eerst het nieuwe, ondertekende manifest
    if (!retried) {
      const fresh = await maybeUpdate(true);
      const h = fresh?.files?.[path];
      if (h && h !== hash) return verified(path, h, true);
    }
    await warn('file', path);
    return new Response('Kring: dit bestand klopt niet met de ondertekende versie en wordt niet geladen.', { status: 503, headers: { 'content-type': 'text/plain; charset=utf-8' } });
  }
  const headers = new Headers(path.endsWith('.html') ? PAGE_HEADERS : { 'x-content-type-options': 'nosniff' });
  if (!path.endsWith('.html') && r.headers.get('content-type')) headers.set('content-type', r.headers.get('content-type'));
  const res = new Response(body, { status: 200, headers });
  await files.put(key, res.clone());
  return res;
}

async function handle(event) {
  const req = event.request;
  const url = new URL(req.url);
  const nav = req.mode === 'navigate';
  const files = (await (nav ? maybeUpdate(false) : loadCurrent()))?.files;
  if (!files) return fetch(req); // (nog) geen geldige release: zoals zonder lader
  // beheer: het hoofdadres stuurt door naar /admin/
  if (nav && url.pathname === '/' && self.location.hostname.startsWith('controlcenter.')) return Response.redirect('/admin/', 302);
  if (url.pathname === '/release.json' || url.pathname === '/release.sig') return fetch(req);
  const path = manifestPath(url, files);
  if (path) return verified(path, files[path]);
  if (nav || CODE.has(req.destination)) {
    // alleen een doorverwijzing van de server mag (bijv. /admin → /admin/); nooit eigen HTML of code
    const r = await fetch(req, { redirect: 'manual' });
    if (r.type === 'opaqueredirect') return r;
    return new Response(nav ? '<!doctype html><meta charset="utf-8"><title>Kring</title><p style="font-family:sans-serif;padding:2rem">Deze pagina bestaat niet.</p>' : '',
      { status: 404, headers: { 'content-type': nav ? 'text/html; charset=utf-8' : 'text/plain' } });
  }
  return fetch(req);
}

self.addEventListener('install', (event) => {
  // alleen installeren met een geldige, ondertekende release
  event.waitUntil(checkUpdate().then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin || event.request.method !== 'GET') return;
  if (url.pathname.startsWith('/v1/') || url.pathname.startsWith('/geo/') || url.pathname.startsWith('/maps/')) return;
  event.respondWith(handle(event));
});

self.addEventListener('message', (event) => {
  if (event.data?.t === 'kring-check') event.waitUntil(maybeUpdate(true));
});
