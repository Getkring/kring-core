# Kring Core (kring_core)

## License: read this first

**Kring Core (kring_core) is licensed under the Functional Source License, Version 1.1, ALv2 Future License
([FSL-1.1-ALv2](LICENSE.md)). Copyright 2026 GetKring.com.**

By using, copying, modifying or redistributing this code you agree to the terms in [LICENSE.md](LICENSE.md). If you
do not agree, you have no right to use the code. Every source file of this package carries the header
`SPDX-License-Identifier: FSL-1.1-ALv2`.

**You may:**

- read, study and audit the code, including the cryptography and the server's view of the data;
- build and run it to test it, and to verify Kring's privacy and end-to-end encryption claims;
- do security research and report findings (privacy@getkring.com, see SECURITY.md);
- use it internally, for non-commercial education and research, and in any other way that is not a Competing Use;
- build tools that are *compatible with the Kring protocol*, as long as they are not a Competing Use.

**You may not:**

- use it in a competing app or service: making the code available to others in a commercial product or service that
  substitutes for it or for Kring, or offers the same or substantially similar functionality (a Competing Use, as
  defined in [LICENSE.md](LICENSE.md));
- use the names "Kring" or "GetKring" or the Kring logo, except as [TRADEMARKS.md](TRADEMARKS.md) allows.

**Apache 2.0 after two years.** Each version becomes available under the Apache License, Version 2.0 on the second
anniversary of the date it was made available. The trademark policy keeps applying after that date.

**Commercial license.** For a use that the FSL does not permit, ask for a commercial license at
**legal@getkring.com**.

The rest of Kring (the apps, the server, the rest of the web dashboard, the website and the app-side logic such as the
timeline) is not covered by this license and is not part of this package.

This summary is for convenience only; [LICENSE.md](LICENSE.md) governs.

## What this package is

The part of Kring that decides what the server can and cannot read, so that anyone can check it:

- envelopes and end-to-end encryption (XChaCha20-Poly1305, X25519, Ed25519 with one strict verification rule), padding
  in 256-byte blocks, UUIDv7 ids;
- the signed member list of a circle (the roster, "kringboek"), key epochs and key boxes for key rotation;
- invites and their rules, joining a new phone via the phone number, QR pairing of the web dashboard;
- per-friend hiding (`SealedFor`), the encrypted vault and the sealed support bundle;
- the payload schemas: the JSON of what is inside an envelope (locations, status, places, alerts, consent, driving
  markers, profile photos), without the app logic that interprets them;
- verification of the signed web dashboard release (`web_release.dart`).

The server never decrypts anything; only clients use this code. The browser counterparts (`web/js/proto.js`,
`roster.js`, `keys.js`, `support-seal.js`, `store.js`, `persist.js`, `guard.js`) and the native ports
(`KringSeal.swift`, the watch's `Crypto.kt`) implement the part of these rules their platform needs; `docs/SPEC.md`
section 17 says which part, how each is tested against this package, and where they are known to differ.

## Tests

```bash
dart pub get
dart analyze --fatal-infos && dart test
```

`tool/vector.dart` writes the shared test vector that the browser tests read (inputs with this package's verdict next
to each); the other files in `tool/` build its cases and the fixtures:

```bash
dart run tool/vector.dart > ../../web/test/core-vector.json
```
