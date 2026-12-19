# Changelog

## Unreleased

Initial source-available release of the Kring core, under FSL-1.1-ALv2.

Included:

- `packages/kring_core`: envelopes and the circle cipher (XChaCha20-Poly1305 with signed senders), padding, key boxes
  and key epochs, the signed roster ("kringboek"), strict Ed25519 verification, web dashboard pairing, invites and invite
  rotation rules, phone-join proof rules, the message verdict, per-friend ghost mode (`SealedFor`), personal vault
  cryptography, support seals, install codes, UUIDv7, bounded decompression, payload data classes, and verification of
  the signed web dashboard release.
- Browser counterparts: `web/js/proto.js` (crypto part), `web/js/roster.js`, `web/js/keys.js`, `web/js/support-seal.js`,
  `web/js/guard.js`, `web/js/store.js`, `web/js/persist.js`, the pinned loaders `web/sw.js`, `web/sw-2.js`,
  `web/sw-3.js`, and the bundled noble cryptography in `web/vendor/noble-2.js`.
- `apps/mobile/ios/Runner/KringSeal.swift` (iOS Location Push extension) and
  `apps/wear/core/src/main/kotlin/com/getkring/wear/core/Crypto.kt` (Wear OS).
- Invite links hold no circle key (`j2=`): the joiner adds itself to the signed roster and a member's phone seals the
  current key to it; links with the key from earlier apps are still accepted. A new circle key leaves a keyless link
  open for the next person; a member confirms such later joins for apps from before keyless links.
- A circle key is replaced once it is 30 days old (`key_age.dart`), by one member in turn.
- `Ed25519Strict.kt`: the watch verifies signatures with the same strict rule as the phone and the browser.
- Browser tests of the public files (`web/test`), runnable with Node alone, including the cross tests that hold the
  browser files to Dart's verdicts through one vector (`packages/kring_core/tool/vector.dart`,
  `web/test/core-vector.json`).
- The browser opener of a support seal stops unpacking at 16 MiB, like the Dart one (`gunzipBounded`).
- SPEC.md section 17 lists what each mirror implements and where it differs from the Dart reference; section 6.7
  describes the local roster policy; section 3.6 the mandate of the iOS Location Push extension.
- Received MACs and key commitments are compared in constant time (`macEquals`), in Dart and in the browser.
- The iOS Location Push extension accepts a server URL only if its host is exact: `https` with a host, or `http` to
  exactly `localhost` or `127.0.0.1`.
- `web/vendor/noble-build`: the bundled noble build can be rebuilt byte for byte from pinned releases (`npm run verify`).
- Documentation: specification, payloads, threat model, design notes, server data, web release.
