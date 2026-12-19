# Threat model

This document describes what Kring's end-to-end encryption protects, against whom, and where its limits are. It covers
the code in this repository and states plainly what this code cannot prove. Specification details are in SPEC.md; the
server's stored data is in SERVER-DATA.md.

## Assets

- **Locations and history**: points, status, steps, driving markers (`loc_batch`, `status`).
- **Places and events**: shared places (name, position, schedules), arrivals and departures.
- **Identity within a circle**: display names, colours, profile pictures, circle names.
- **Alerts and SOS** content, notification preferences and consent.
- **Keys**: circle keys, device signing and box keys, vault keys, pairing secrets.
- **The personal vault**: settings and own history stored encrypted on the server.
- **Membership integrity**: who is in a circle, and that nobody can be added or impersonated unnoticed.

## Adversaries

1. **The server**, meaning the operator, anyone who compromises it, or anyone with a copy of its database and
   configuration.
2. **A network attacker** between clients and server. All traffic uses TLS; the design does not rely on TLS for
   confidentiality of content.
3. **A circle member**, who legitimately holds the circle key.
4. **A former member**, who still holds old circle keys.
5. **Someone who sees an invite link** (for example in a chat backup or screenshot).
6. **Someone who takes over a phone number** (SIM swap, reissued number).
7. **Third-party services** the system uses (push, SMS, app stores, attestation).

Out of scope: an attacker who controls a member's unlocked phone or its operating system, and malware on a device that
runs the web dashboard.

## What the server cannot do (if the clients behave as this code specifies)

- **Read content.** Envelope bodies, key boxes, vault blobs and support seals are encrypted with keys it does not hold
  (XChaCha20-Poly1305; SPEC.md sections 3, 5, 11, 15).
- **Alter or move a message.** Circle, sender, epoch, sequence number and type are bound to the ciphertext as associated
  data; any change makes decryption fail.
- **Impersonate a member.** Envelopes are signed with the sender's Ed25519 key inside the ciphertext; clients verify with
  one strict rule on every platform (SPEC.md section 4).
- **Add a device of its own to the roster.** Every roster entry needs a member's signature, or for an invite join the
  one-time invite key from the link plus the new device's own signature. A server-side membership row without a roster
  entry gets no circle key from honest clients.
- **Hand out its own circle key.** Clients accept key boxes only from roster members entitled to give that epoch, and
  only on an anchored roster (SPEC.md sections 5.2, 6.5).
- **Choose key epochs.** Epoch labels from the server or from a link are never proof; new epochs are chosen above every
  epoch the device knows (SPEC.md section 5.4).
- **Speed up a phone-number join.** The 24-hour wait before a phone joined via its number receives older keys is derived
  from the signed roster (SPEC.md section 8.1).
- **Read the invite key in an invite link**, which sits in the URL fragment that browsers do not send. The link holds no
  circle key at all (SPEC.md section 7).
- **Have a circle key handed to a device of its own.** A member's app hands the key only to a device that the signed
  roster admitted on an invite, never to one the server merely lists as a member (SPEC.md section 7.2).
- **Roll back the web dashboard** on a browser or phone that has already seen a newer signed release (WEB-RELEASE.md).

## What the server can see and do

The server is trusted for availability and sees a lot of metadata. Specifically (from the server code, see
SERVER-DATA.md):

- **Who talks to which circle, and when.** For every envelope: circle id, sender device id, key epoch, sequence number,
  type, receive time and a client-made UUIDv7 id that encodes the client's clock time. Message frequency and timing per
  device are visible, and with them patterns such as when someone is active or travelling.
- **Sizes**, rounded up to 256-byte blocks (vault blobs: to powers of two).
- **Message types**, including when an SOS or an alert is sent, and whether an SOS is marked as a quiet follow-up
  (an unauthenticated hint the app adds).
- **The membership graph in clear.** Roster entries are signed but not encrypted: device ids, public keys, roles
  (including `child`), invites, joins, removals, watch links and times. The server's own tables add each child's age
  band (`u13`, `13to16`), plan, circle kind (family or friends) and web dashboard pairings.
- **IP addresses** of every connection, and therefore approximate locations of devices when they connect. The server
  code strips IP addresses from its own logs; what the reverse proxy and hosting provider log is outside this code.
- **Push tokens** (Firebase, Apple Location Push), app versions, languages and platforms per device.
- **Phone numbers** in plain text when a user links a number: the server needs them to send the SMS code. It stores a
  slow keyed hash, and for accounts it has not migrated yet an older fast keyed hash (SERVER-DATA.md).
- **Geographic area of map requests.** Map tiles and geo data come from Kring's own server. According to the app code
  (not in this repository) the apps fetch geo data in large bundles (about 50 by 50 km for detail data) and fetch a
  fixed decoy bundle with each one; the server still learns a coarse area of interest.
- **Support data** in plain text when a user contacts support: e-mail, name, messages and technical logs. An optional
  data day is sealed to the support key.
- **A display name during web pairing, from old apps only.** App versions before 0.42.0 also sent the pairing phone's
  profile name in plain text next to the encrypted pairing package. Current apps send it only inside the sealed package,
  and the server ignores and never relays a plain-text name an old app still sends.

The server can also:

- **withhold, delay, drop or reorder** envelopes, roster entries and key boxes, or deny service entirely;
- **replay** old envelopes; clients ignore an older `profile` replay, and other data is ordered by its own encrypted
  timestamps or by place id, but a replay is not otherwise rejected by the code in this repository. Whether a replayed
  `sos`, `alert` or `event` is shown again is decided by app code that is not included;
- **show different members different rosters.** This is detectable: members can compare the 20-digit circle code, and
  each status carries the sender's view of the roster head inside the ciphertext;
- **delete data** early, or keep it longer than its clean-up code says (retention is enforced by the server only);
- **send generic push notifications** to known tokens; an SOS alarm is raised only by the app after it decrypts and
  verifies a signed SOS from a member;
- **serve a different web dashboard.** Mitigated, not excluded; see below.

## Members and former members

- A member holds the circle key and can read everything sent in the circle under the epochs it holds. That is the
  purpose of the circle. Per-friend ghost mode (SPEC.md section 10) hides one member's location from chosen members.
- Signatures stop a member from writing in another member's name in a strict circle; such a message is flagged as
  forged. Every circle made since the roster exists is strict. In a circle from before the roster that is not sealed
  yet, a device that has never seen a signed message from a sender still accepts an unsigned one in that sender's name
  (SPEC.md section 3.5).
- **The vault escrow.** A person's vault key is kept in escrow under the circle key so that a new phone can get it
  back. In the first format (v1) any member holding that circle key can open it, and with it that person's vault. In
  the current format (v2) the server holds a second half that it releases only to the owner's proven devices; that
  release is server behaviour and cannot be checked from this code (SPEC.md section 11).
- There is **no forward secrecy per message**: anyone holding a circle key of an epoch, together with the server's
  ciphertext, can read every message of that epoch. Keys are rotated when a member is removed, when an invite is
  revoked, when an invite whose link carried the key (an earlier app's) is used up or expires, and in any case once a
  key is 30 days old (SPEC.md section 5.4). A removed member cannot read messages sent under later epochs, but keeps
  what it could read before. A circle key that leaks on its own therefore opens what was sent while it was in use:
  about 30 days when the members' phones run the app, longer by up to four days while an invite is open or phones take
  turns, and without limit in a circle where no phone that may make a key runs the app.
  This does **not** protect against a compromised member device: it holds the device's box key, to which every later
  circle key is sealed, and the earlier circle keys it kept to read history.
- **Invite links** hold no circle key. Someone who sees a link learns no key, with or without the server's ciphertext.
  A link is still a bearer token while it has a free place and is not expired (72 hours, plus the tolerance for
  differing clocks, SPEC.md section 7.4) or revoked: whoever
  holds it can join in the invitee's stead. That join is a signed roster entry every member's app shows, the joining
  device then receives the current circle key from a member, and the inviter can remove it; it cannot happen silently.
  Links made by apps before this format do carry the key, and are still accepted; for those the earlier bound applies
  (the key is replaced at most 72 hours after the invite was made, SPEC.md section 7.3).
- **A joiner reads back to the last key change.** It receives the circle's current key, which also opens what was sent
  under that key before it joined, for as long as the server keeps it.
- **Phone-number takeover.** A new phone that joins through a verified number receives the current circle key once a
  member device admits it, so it can see what is shared from then on; older keys (history) only after 24 hours without
  being removed, or a confirmation from a member that vouches. The circle highlights such a phone for 7 days. Whether
  and when admission happens automatically is decided by the app code, which is not in this repository.

## What the clients enforce (code in this repository)

- Envelope decryption with AAD, strict UTF-8 and strict padding; sender signature verification; the message verdict
  (SPEC.md section 3).
- Strict, cross-platform Ed25519 and canonical base64url.
- Roster verification: hash chain, signatures, per-operation permissions, invite limits, trusted head, fail closed when
  the trusted head is missing (SPEC.md section 6).
- Key box acceptance rules, key commitments and anchors, epoch proof and relabelling (SPEC.md section 5).
- Invite rotation rules and the phone-join proof rules (SPEC.md sections 7, 8).
- Web viewer expiry (`exp`) and the web release signature, file hashes and rollback rule (WEB-RELEASE.md).

The Dart package is the reference; the browser, iOS-extension and watch code implement the part their platform needs,
and SPEC.md section 17 lists where they differ. Dart, browser and watch apply the same strict signature rule and are
tested against the same crafted cases (SPEC.md section 4). Design choices a
reviewer is likely to question, and the limits that follow from them, are collected in DESIGN-NOTES.md.

## The web dashboard

The dashboard runs in a browser on Kring's own origin, so the server could in principle serve code that steals keys.
The defences (WEB-RELEASE.md): releases are signed offline with a key the server does not hold; a pinned service-worker
loader serves only files whose hash matches the signed manifest and never rolls back; any change to the loader triggers
an alarm that wipes the keys; by default the browser keeps keys in memory only; and the phone checks what the server
serves before it pairs a browser. Limits:

- **First visit.** The very first page load in a browser comes from the server before the loader is installed. A
  server that is malicious at that moment can serve other code; the phone's check before pairing is the backstop, and it
  is a spot check that a targeted server could tell apart from a real browser.
- **Loader replaced while no dashboard page is open.** The alarm only runs in pages that run the guard. A loader
  replaced while no such page is open is not detected by the browser; it could read anything the browser keeps on disk.
  This is why session-only mode, which keeps nothing tied to a circle on disk, is the default.

## Third-party services (from the server and app code)

- **Firebase Cloud Messaging (Google)** and, for iPhones, **Apple Push Notification service**: device push tokens and the
  timing of wake-up pushes. Pushes carry no content: `{"t":"wake"}`, plus a fixed, nameless generic text for SOS and for
  older apps. Apple Location Push (iOS) is sent by the server directly to Apple; the iPhone then sends one encrypted
  point as a normal envelope.
- **Brevo** (SMS): receives the phone number and the login code text.
- **An SMTP mail service**: e-mail addresses and message text for support replies and the website waitlist.
- **Google Play and the Apple App Store**: app distribution, subscription purchase tokens and transaction data; **Play
  Integrity** and **App Attest** for the genuine-app check.
- **Maps**: tiles and geo data are served by Kring's own server (the web dashboard's content policy allows connections
  only to its own origin). The apps can hand a position to the phone's own maps app when the user asks for directions.

## What cannot be verified from this code

This repository contains the protocol and cryptography, not the whole product. Reading and testing it does **not**
establish:

- **That the shipped apps are built from this code.** The app binaries in the app stores, the iOS extension and the
  watch app are built from a larger private code base; there are no reproducible builds that tie a binary to this source.
- **What the private parts of the apps do with decrypted data.** The user interface, location engine, timeline, alert
  decisions, logging and local storage are not included. They could, in principle, log, upload or mishandle data after
  decryption, and nothing here rules that out.
- **The server's behaviour.** The server code is not included. SERVER-DATA.md is written from it, but you cannot check
  what the running server stores, logs, retains or shares, or that its clean-up actually runs.
- **Metadata handling.** IP addresses, timing, sizes, push tokens and the membership graph are visible to the server and
  its hosting provider (see above). Whether they are logged elsewhere (reverse proxy, hosting, backups) is not visible
  in this code.
- **The web dashboard as served.** The loader and the signature scheme are here, but the full dashboard code is not.
  The signed release proves that served files match what was signed with the release key, not what those files do; and
  the first-visit and loader-replacement limits above apply.
- **Third-party services.** What Google, Apple, Brevo, the mail provider, the app stores and the hosting provider log
  or retain is governed by them.
- **Key handling on devices.** How the apps store private keys (keychain, keystore, backups) is app code that is not
  included. That includes the mandate the iPhone app writes for its Location Push extension, which holds the device's
  signing seed and the current circle keys (SPEC.md section 3.6).

These gaps are why the claims Kring can support with this repository are narrow: the formats and rules here are what an
honest client must follow, and a third party can check that they protect content against the server as described.
