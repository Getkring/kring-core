# The signed web dashboard release

The Kring web dashboard runs in a browser and holds circle keys while it is open. Because it is served by Kring's own
server, a compromised server could try to serve JavaScript that steals those keys. This document describes how releases
are signed, how browsers and phones check them, and how a third party can check them too. Sources: `web/sw-3.js`,
`web/js/guard.js`, `web/js/store.js`, `web/js/persist.js`, `deploy/sw-pins.txt`, and in `packages/kring_core`
`web_release.dart` (the format and verification) plus the app's check, from which it was extracted.

## 1. Signing

On the developer's machine, after the web files are final, a tool hashes every file of the web tree and signs the list.
The server only receives the signed result and has no signing key.

`release.json` (the manifest):

```json
{"v": 1, "built": "<UTC time, ISO 8601>", "files": {"<path>": "<hash>", "...": "..."}}
```

- `path`: relative to the web root, `/` separators, every file except `release.json` and `release.sig`;
- `hash`: base64url (no padding) of the SHA-256 of the file's bytes.

`release.sig`: base64url Ed25519 signature over the bytes of `'kring-web1|'` followed by the exact bytes of
`release.json`.

Release public key (base64url, 32 bytes): `L34MapRRKiR4kO9fOqjk4hZTHW0oUdhV4b5ff6vv5RE`. It is pinned in the loader
(`RELEASE_PK` in `web/sw-3.js`) and in the app. Before upload, the deploy process checks that the signature verifies
against this pinned key and that the tree matches the manifest exactly.

## 2. Pinned loaders (`web/sw.js`, `web/sw-2.js`, `web/sw-3.js`)

The dashboard is served through a service worker, "the loader". Published loaders never change: their SHA-256 hashes
(hex, `sha256sum` format) are pinned in `deploy/sw-pins.txt`, and deploys refuse a tree whose loaders differ from the
pins or that lacks `sw-3.js`. A new loader gets a new file name. `sw-3.js` is the current one; `sw.js` and `sw-2.js` are
retired but stay byte-identical, because browsers that still run them must be able to migrate.

What `sw-3.js` does:

- **Installs only with a valid signed release.** It fetches `release.json` and `release.sig`, verifies the signature
  with WebCrypto Ed25519, and requires `v = 1`, a valid `built` date, `built` not before `2026-12-15T12:00:00.000Z`
  (`MIN_BUILT`) and the loader itself (`sw-3.js`) listed in the manifest.
- **Never rolls back.** A new manifest is accepted only if it is validly signed and its `built` is newer than the one
  held. A fresh install refuses a release older than 365 days.
- **Re-verifies its own cache.** The signed manifest and signature are stored together and re-verified whenever the
  worker starts. Every file is hashed against the manifest before it is served, also on a cache hit, because any code
  that ever ran on the origin could have written to the cache. A cache entry that does not match is dropped and reported
  to the page as tampering.
- **Answers every page and code request itself.** Navigations and code destinations (documents, frames, scripts,
  workers, styles and similar) get only a file from the manifest, a server redirect, or a synthetic error page, never the
  server's own body. Only plain data requests (API calls, images, fonts, map data) go to the server unchecked.
- **Sets fixed security headers** on everything it serves, including a Content-Security-Policy that allows scripts,
  styles and connections only from the dashboard's own origin, and derives the Content-Type from the file extension.
- Checks for a new release at most every 5 minutes on navigation, and when the page asks.
- Accepts a second, test release key only when the page's host name is exactly `localhost`.

## 3. The guard (`web/js/guard.js`)

The guard runs in every dashboard page (dashboard, invite page, admin pages) and is itself served from the signed
release.

- It registers `/sw-3.js` on scope `/`. A first visit, or a hard reload, is not served by the loader; the guard then
  reloads once so the page comes from the signed cache.
- It reports whether the page's own code came from the current loader holding a valid release. Pairing and invites run
  only then.
- **Alarm.** Because a published loader never changes, any update of the registered worker is treated as an attack, as
  is a service worker on any other scope of the origin. The alarm removes the dashboard keys from this origin's storage,
  wipes the page's session and shows a full-screen warning. While a page is open, the guard asks the browser to re-check
  the loader every 5 minutes and when the page becomes visible.
- **Migration** from a retired loader registers the new one on top and removes the old registration only once the new
  one is active. If migration keeps failing for 3 days the keys are wiped instead of being left under a retired loader.

**Key storage** (`web/js/store.js`, `web/js/persist.js`). By default ("this session only") the browser keeps its keys
and everything tied to a circle in page memory only; nothing goes to `localStorage`, `sessionStorage`, IndexedDB or the
Cache API, and the keys are gone when the tab closes or reloads. Only after the explicit choice "remember this browser"
are keys written to `localStorage` (a browser that already stored keys before this choice existed stays remembered).
A session-only browser also has a deadline of at most 12 hours, enforced by the
browser, the server and every phone (SPEC.md section 9).

## 4. The phone's check before pairing

The app checks what the server actually serves before it lets a user pair a browser (the app code is not in this
repository; the verification logic is in `web_release.dart`):

- It fetches the dashboard the way a first browser visit does: the page, the fonts, styles, scripts and module imports
  the page loads, the loader as a service-worker script, then the release files as the loader fetches them.
- It verifies `release.sig` over `'kring-web1|' + release.json` against the pinned key with strict Ed25519, rejects a
  release older than the newest one the phone has already seen, and compares the SHA-256 of every fetched file with the
  manifest. A script or style that the page loads but the manifest does not list counts as a difference.
- A failed or incomplete check is "not checked", never OK. An OK is valid for 7 days, and the check is always repeated
  right before pairing. There is no "pair anyway".

This is a spot check, not a guarantee: a server that wants to can try to recognise the check (for example by its TLS
and HTTP/2 fingerprint) and serve it different files than it serves a real browser.

## 5. Checking a release yourself

Anyone can repeat the core of the check. The dashboard is served from `https://app.getkring.com/`.

1. Download `/release.json` and `/release.sig` and keep the exact bytes.
2. Verify the Ed25519 signature (base64url-decode `release.sig`) over the bytes `kring-web1|` followed by the bytes of
   `release.json`, with the public key above. In Node.js, for example, a raw Ed25519 public key can be imported as DER
   SPKI by prefixing the hex bytes `302a300506032b6570032100` to the 32 key bytes, then checked with
   `crypto.verify(null, message, key, signature)`. (Standard libraries are slightly more lenient than Kring's strict rule
   in SPEC.md section 4; for an honest signature the result is the same.)
3. For each entry in `files`, download `/<path>` and compare base64url(SHA-256(body)) with the manifest value. Note
   that the server serves `index.html` for directory paths.
4. Check that the SHA-256 (hex) of `/sw-3.js` equals its line in `deploy/sw-pins.txt`, and that `RELEASE_PK` in it is
   the key above.
5. Over time, check that `built` only moves forward.

A verifier script may be published later. Whatever you fetch only proves what the server sent to you at that moment;
it cannot prove what it sends to other browsers.

## 6. Limits

- The signature proves that the served files are the files signed with the release key. It does not prove what those
  files do; most of the dashboard code is not in this repository.
- The very first visit in a browser runs code the server sends before the loader exists.
- A loader replaced while no dashboard page is open in that browser is not detected by that browser. Session-only
  storage limits what such code could find.
- Whoever holds the release private key can sign any release. It is kept off the server, on the developer's machine;
  that cannot be verified from this code.
