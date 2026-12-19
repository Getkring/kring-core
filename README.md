# Kring core

Kring is a location-sharing app for families and friends. Members of a "circle" share where they are, places such as
"Home" or "School", arrival and departure notifications and SOS alerts. Content is end-to-end encrypted: the phones
encrypt and sign everything they send, and the Kring server stores and forwards ciphertext it cannot open.

This repository contains the part of Kring that makes that claim checkable: the wire protocol and the cryptography, as
they run on the phones, the watch and in the browser. It is published under a source-available licence so that anyone
can read, test and audit it.

**Most of Kring is not in this repository.** The app user interface, the server, push delivery, the location engine,
the timeline, geo and recap logic, speed and driving-behaviour analysis, the rules that decide which alerts to show,
and the website are not included. See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for what that means for what you can
and cannot verify from this code.

## What is included

| Path | What it is |
| --- | --- |
| `packages/kring_core` | Pure-Dart package (no Flutter): envelopes, cipher, padding, key boxes, the roster ("kringboek"), strict Ed25519, pairing, invites and invite rules, phone-join rules, message verdict, personal vault crypto, support seal, install code, UUIDv7, per-friend ghost mode (`SealedFor`), payload data classes, and verification of the signed web dashboard release. |
| `web/js/proto.js` | Browser counterpart of the envelope and key-box code: base64url, envelope open/seal, AAD, padding, strict Ed25519 (`verifySig`), message verdict, invite parsing, pairing, key boxes. |
| `web/js/roster.js`, `web/js/keys.js` | Browser counterpart of the roster and the epoch rules for circle keys. |
| `web/js/support-seal.js` | Opens a support seal in the browser. |
| `web/js/guard.js`, `web/js/store.js`, `web/js/persist.js` | Loader registration and tamper alarm, the browser key store, and the gate for what the dashboard may keep on disk. |
| `web/sw.js`, `web/sw-2.js`, `web/sw-3.js` | Service-worker loaders that only serve the signed web release. Their bytes are pinned in `deploy/sw-pins.txt` and never change. |
| `web/vendor/noble-2.js` | Bundled noble cryptography (curves, hashes, ciphers), with its own licence files. |
| `web/vendor/noble-build/` | How that bundle is built: pinned releases, lockfile, and a check that rebuilds it byte for byte. |
| `apps/mobile/ios/Runner/KringSeal.swift` | Envelope sealing for the iOS Location Push extension, which cannot run Dart. |
| `apps/wear/core/src/main/kotlin/com/getkring/wear/core/Crypto.kt`, `Ed25519Strict.kt` | The same primitives and the same strict signature rule for the Wear OS watch, with their tests under `apps/wear/core/src/test`. |

The Dart package is the reference. The JavaScript, Swift and Kotlin files implement the part of it their platform needs.
Where they must reach the same verdict as Dart they are tested against Dart's; [docs/SPEC.md](docs/SPEC.md) section 17
says what each file covers and lists the known differences.

**The three loaders are frozen.** `web/sw.js`, `web/sw-2.js` and `web/sw-3.js` are published byte for byte as browsers
run them: a browser treats any change to a loader as an attack and wipes its keys. They therefore keep what they had
when they shipped: no licence header (they are covered by [LICENSE.md](LICENSE.md) like the rest), comments in Dutch
in `sw.js`, and in `sw-3.js` short codes (two letters and a number) that refer to findings in internal reviews. Each
finding is described in the comment next to its code; [docs/WEB-RELEASE.md](docs/WEB-RELEASE.md) explains the loaders.

## Documentation

- [docs/SPEC.md](docs/SPEC.md): wire formats, cryptography, the roster, invites, pairing and the web release signature.
- [docs/PAYLOADS.md](docs/PAYLOADS.md): the decrypted payloads and their short JSON keys.
- [docs/DESIGN-NOTES.md](docs/DESIGN-NOTES.md): the design choices a reviewer is likely to question, why they were made,
  and what is planned.
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): what the server can and cannot do, what clients enforce, and what this
  code cannot prove.
- [docs/SERVER-DATA.md](docs/SERVER-DATA.md): what the server stores, per table and column, and for how long.
- [docs/WEB-RELEASE.md](docs/WEB-RELEASE.md): how the web dashboard is signed, served and checked.
- [SECURITY.md](SECURITY.md): reporting vulnerabilities.
- [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md).

## Running the tests

Dart (requires the Dart SDK, 3.5 or newer):

```bash
cd packages/kring_core
dart pub get
dart analyze --fatal-infos
dart test
```

Browser files (requires Node.js 20 or newer, nothing to install):

```bash
cd web
node --test test/*.test.js
```

These tests cover the roster and its local policy, key epochs, messages, invites, strict Ed25519, the support seal, the
key store and loader guard, and the loader pins. Dart and the browser are held to the same verdicts:
`packages/kring_core/tool/vector.dart` writes inputs with Dart's verdict next to each (`web/test/core-vector.json`), and
the `*-vector` tests require the browser files to decide the same. To check that against the Dart code you have, and
not against the file in the repository, write the vector again first:

```bash
cd packages/kring_core
dart run tool/vector.dart > ../../web/test/core-vector.json
cd ../../web && node --test test/*.test.js
```

The vector draws fresh keys on every run, so the file differs each time and the verdicts do not. The private Kring
repository runs more browser tests, for dashboard code that is not included here.

The bundled noble build (`web/vendor/noble-2.js`) can be rebuilt from the upstream releases and compared byte for
byte (requires npm; downloads the pinned packages from the npm registry):

```bash
cd web/vendor/noble-build
npm ci
npm run verify
```

Watch (`apps/wear/core`) and iOS (`KringSeal.swift`): the source files are here to be read. They are built and tested
inside the private app projects, the watch against the same fixtures (`Ed25519StrictTest`, `WearCryptoTest`); the
build files of those projects are not part of this repository.

## Status

- Package version 0.1.0. The formats carry their own version numbers (`kring1`, `kring-box1`, ...); a change to a
  format gets a new label, see [CHANGELOG.md](CHANGELOG.md).
- No independent party has audited this protocol or code ([docs/DESIGN-NOTES.md](docs/DESIGN-NOTES.md), last section).
- There are no reproducible builds: nothing ties the apps in the app stores to this source
  ([docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), last section).
- Tested with Dart 3.10 and Node.js 20; the CI of this repository runs Node.js 22.

## Licence

The code in this repository is licensed under the Functional Source License, Version 1.1, ALv2 Future License
(FSL-1.1-ALv2). Licensor: GetKring.com.

- You may read, study, audit, build and run it, do security research, use it internally and for non-commercial
  education and research, and build tools that are compatible with the Kring protocol, as long as none of that is a
  Competing Use.
- You may not use it in a product or service that competes with Kring (a "Competing Use" as defined in the licence).
- Each version becomes available under the Apache License, Version 2.0 on the second anniversary of the date it was made
  available.
- The names "Kring" and "GetKring" and the Kring logo are not licensed by the FSL; see [TRADEMARKS.md](TRADEMARKS.md).

This summary is for convenience only: [LICENSE.md](LICENSE.md) governs. For a use the licence does not permit, ask
legal@getkring.com about a commercial licence. Third-party code under `web/vendor/` keeps its own licence.
