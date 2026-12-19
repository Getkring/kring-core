# Design notes

This document answers the questions a careful reviewer is likely to ask about Kring's protocol: why a choice was made,
what it costs, and what is planned. It does not repeat the formats (SPEC.md) or the adversaries (THREAT-MODEL.md).
Where a choice is a weakness, it says so.

## 1. One symmetric key per circle, no ratchet

A circle shares one 256-bit key per epoch. Every member encrypts with it and signs with its own Ed25519 key.

- **Cost.** There is no forward secrecy and no post-compromise security within an epoch. Whoever obtains the key of an
  epoch, together with the server's ciphertext, reads everything sent under it.
- **Why.** Location sharing is a broadcast to a small group in which phones are offline for hours, a watch and a browser
  take part, and a member must be able to read the last days of history after reinstalling. A pairwise or tree ratchet
  (Signal sender keys, MLS) solves the first two problems and makes the third harder. The first version chose the simple
  construction that could be specified and tested completely on four platforms.
- **Bound.** An epoch ends when a member is removed, an invite is revoked, a joiner had to make its own key, and in any
  case once it is 30 days old (`keyAgeDue`, SPEC.md section 5.4). That rule makes a rotation due; it is carried out by
  a member's phone, so the bound is about 30 days in a circle whose phones run the app, up to four days more while an
  invite is open or phones take turns, and none in a circle where no phone runs the app.
- **What the 30 days do not give.** Members keep earlier keys so they can read history, and every new key is sealed to
  each member's long-lived box key. Someone who takes over a member's device, or its box key, reads the earlier epochs
  that device still holds and every later one until the device is removed. This is weaker than a ratchet, which is
  why it is listed here and not called forward secrecy.
- **Also not verifiable from this code.** The server deletes envelopes after its retention period, which bounds what an
  old key can open, but only the server enforces that.
- **Planned.** Deleting circle keys on the device once nothing on the server can still be under them, and replacing a
  device's box key on a timer. Not implemented.

## 2. The invite link carries no circle key

Until this version the link fragment held the current circle key. It now holds only the one-time invite key and the
hash of the signed `invite` entry (SPEC.md section 7).

- **How the joiner gets a key.** It adds itself to the signed roster; a member's phone then seals the current key to
  it. If no member answers within five minutes, the joiner makes the circle's next key itself. The keyless link stays
  open at that key, on the server and in the roster policy, so the next people on it join as the first did.
- **Why not always the joiner's own key.** That would need nobody online and would give a newcomer nothing from before
  it joined. But every app already in use treats a join on an invite after a newer key as suspect, and the server drops
  open invites at a new key. A key per join would therefore end every other open invite and every further place on the
  same link. The hand-over changes nothing in the roster, so apps of every version keep agreeing on it.
- **Older apps after a new key.** Apps from before keyless links still hold a join after a newer key suspect. A member
  with a current app clears that for them with a `confirm`, which every version honours; until then the joiner makes no
  key of its own (an older app would refuse it), and waits for a member instead. An older app can show a warning in
  the short time between such a join and its confirmation.
- **Why not a sealed key waiting on the server.** A key sealed under a secret from the link would be readable by anyone
  with the link and the server's data: the same exposure as before, one step removed.
- **Cost.** A newcomer usually waits a few seconds, and up to five minutes when no member's phone can be woken. It can
  read what was sent under the current key before it joined. A link remains a bearer token while it has a free place:
  whoever holds it can join instead of the invitee, visibly.
- **Earlier links.** Still accepted, because an inviter with an earlier app makes nothing else. No current app makes
  one. Ending them is a server setting (the minimum app version that may create and accept invites), not a date in the
  code.
- **Web dashboard.** A browser never makes or hands out a circle key, so it cannot join on a keyless link. It is linked
  from a phone by QR code (SPEC.md section 9).

## 3. The roster is signed but not encrypted

The server stores every roster entry in clear: device ids, public keys, roles including `child`, invites, joins,
removals and their times.

- **Cost.** The server knows the membership graph and who is a child. THREAT-MODEL.md lists this as visible metadata.
- **Why.** The server enforces limits that depend on it (circle size per plan, who may fetch a circle's envelopes).
  Hiding the roster would mean enforcing those rules without knowing the members, which this design does not attempt.
- **Planned.** Nothing. This is a property of the design, not an open task.

## 4. The sender's signature is appended to the JSON text

`seal` signs `'kring-env1|' || aad || '|' || json` and appends `,"_s":"<sig>"` to the JSON text before encrypting;
`open` finds it with one anchored pattern at the end of the text and verifies the text before it (SPEC.md section 3).

- **Why not a binary frame.** The format grew out of unsigned envelopes; old apps read the payload and ignore `_s`. The
  signature covers the exact bytes the recipient decrypted, so there is no canonicalisation step that could differ
  between Dart and JavaScript.
- **What makes it safe.** The signature is inside the AEAD, so only circle-key holders can present one at all. Any `_s`
  field that is not exactly the signature tail counts as a forgery, never as unsigned (`SenderProof.invalid`).
- **Unsigned messages.** They exist because the first apps did not sign. The rule is in `message_rules.dart`: once a
  sender has signed under an epoch, anything unsigned from that sender at that epoch or later is treated as forged; in
  a strict circle unsigned messages count only for members who were enrolled before the roster existed, and only for
  older epochs. A circle-key holder can therefore not downgrade a signing member to unsigned.
- **Cost.** It is unusual, and unusual constructions deserve more review than standard ones. Please review it.

## 5. The key box derives its key with one SHA-256

`boxKey = SHA-256('kring-box1' || shared || eph.public || recipientBoxPk)` (SPEC.md section 5.1).

- **Why this is sufficient.** The input has a fixed layout (10-byte label, three 32-byte values), so there is no
  ambiguity between fields. Both public keys are bound into the key, as in libsodium's sealed boxes, which hash the two
  public keys for the nonce. The shared secret is used once, with a fresh ephemeral key per box.
- **Why not HKDF.** HKDF would be the conventional choice and would add nothing against the attacks considered here. It
  was not worth a second wire format that every platform must keep supporting.
- **Low-order keys.** A box whose shared secret is all zeros (a low-order ephemeral key) is refused on every platform,
  by an explicit check and not by whatever the library happens to do. A key box is anonymous by construction, so its
  confidentiality never rested on who made it: the box is also signed by the giver, and clients accept it only from a
  roster member entitled to give that epoch (SPEC.md section 5.2).

## 6. One circle key, several uses

The circle key of an epoch is used directly as the AEAD key for envelopes (`cipher.dart`), as the HMAC key for the
enrolment MAC and the key anchor (`roster.dart`), and as the AEAD key for the vault escrow (`vault_crypto.dart`).

- **Why this holds.** Every use has its own label in the MAC input or the associated data (`kring1|`,
  `kring-enroll1|`, `kring-ka1|`, `kring-vault-escrow1|`, `kring-vault-escrow2|`), and HMAC-SHA256 and
  XChaCha20-Poly1305 are unrelated constructions, so an output of one is not a valid input of another.
- **Cost.** Deriving one sub-key per purpose is the conventional design and would make this argument unnecessary. It
  was not done because the formats were already in use; a next format version should derive sub-keys.
- **MAC comparison.** The enrolment MAC, the key anchor and the key commitment are compared with `macEquals`
  (`mac_equals.dart`, and the same function in `web/js/roster.js`), which walks the whole value whatever the first
  difference, so the time taken does not tell how much of a forged value was right. The length is not hidden; every MAC
  and commitment has a fixed length. A test in `web/test/mac-equals.test.js` fails if `roster.js` or `keys.js` compares
  one of them with `===` again. This is ordinary hygiene rather than a fix for a known attack: the comparison runs on a
  member's own device, and an attacker would need a timing channel into that device.

## 7. Pure-Dart and JavaScript cryptography

The phone uses the Dart `cryptography` package and its own strict Ed25519 verification (`ed25519_strict.dart`, written
with `BigInt`); the browser uses the bundled noble libraries.

- **Cost.** Neither the Dart package nor the strict verifier has had an independent audit that we know of. The Dart
  and Kotlin strict verifiers are not constant time; they handle public data only (public key, message, signature).
  Signing uses the libraries, not this code.
- **Mitigation.** One fixture of 216 crafted signatures plus 300 honest ones, generated with independent formulas,
  which Dart, the browser and the watch must all decide identically.
- **The bundled noble build.** `web/vendor/noble-2.js` is a minified bundle of the noble libraries by Paul Miller
  (MIT; the licence files are next to it): `@noble/hashes` 1.4.0, `@noble/curves` 1.4.2 and `@noble/ciphers` 0.5.3,
  bundled by esbuild 0.25.0. `web/vendor/noble-build` holds the entry file, the exact versions and a lockfile with the
  registry checksums; `npm ci && npm run verify` there rebuilds the bundle and fails unless it is byte-identical to the
  committed file (sha256 `47022c04…00149e`). CI runs that check on every push. These are not the newest releases;
  moving to newer ones is a deliberate change with its own review (new pins, a new expected hash, a new web release),
  not something an update of a dependency can do unnoticed. Its Ed25519 point addition is incomplete for some crafted points, which is why `proto.js` does its own
  strict verification and does not rely on the library's; the tests in `web/test` also hold the bundle to Dart's
  results and to the crafted signature cases.

## 8. Memory

Keys are ordinary byte arrays in Dart, JavaScript and Kotlin. They are not locked in memory and cannot be reliably
zeroed in these runtimes. An attacker who can read a member's process memory is out of scope (THREAT-MODEL.md).

## 9. What has not been reviewed independently

No external party has audited this protocol or code. The tests and the internal reviews that shaped it are no substitute
for that. If you review it, SECURITY.md says how to report what you find; design objections are as welcome as bugs.
