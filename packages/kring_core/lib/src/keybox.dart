// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'b64.dart';
import 'mac_equals.dart';
import 'roster.dart';

/// A device's X25519 key pair for receiving circle keys.
class DeviceKeyPair {
  DeviceKeyPair._(this.privateKey, this.publicKey);

  /// 32 bytes; never leaves the device.
  final Uint8List privateKey;
  final Uint8List publicKey;

  static final _x = X25519();

  static Future<DeviceKeyPair> generate() async {
    final kp = await _x.newKeyPair();
    return DeviceKeyPair._(
      Uint8List.fromList(await kp.extractPrivateKeyBytes()),
      Uint8List.fromList((await kp.extractPublicKey()).bytes),
    );
  }

  static Future<DeviceKeyPair> fromPrivate(List<int> privateKey) async {
    final kp = await _x.newKeyPairFromSeed(privateKey);
    return DeviceKeyPair._(Uint8List.fromList(privateKey), Uint8List.fromList((await kp.extractPublicKey()).bytes));
  }

  Future<SimpleKeyPair> _pair() => _x.newKeyPairFromSeed(privateKey);
}

final _aead = Xchacha20.poly1305Aead();

Uint8List _aad(String circle, int epoch, String device) =>
    Uint8List.fromList(utf8.encode('kring-box1|$circle|$epoch|$device'));

/// A shared secret of all zeros comes from a low-order public key: the "secret" is then known to everyone. Checked
/// here and not left to the library, so every platform refuses the same boxes (web/js/proto.js, Crypto.kt).
Future<SecretKey> _boxKey(List<int> shared, List<int> ephPk, List<int> recipientPk) async {
  var any = 0;
  for (final b in shared) {
    any |= b;
  }
  if (shared.length != 32 || any == 0) throw const FormatException('Key box with a low-order key');
  final h = await Sha256().hash([...utf8.encode('kring-box1'), ...shared, ...ephPk, ...recipientPk]);
  return SecretKey(h.bytes);
}

/// Seals [key] for one device (ephemeral X25519 + XChaCha20-Poly1305): ephPk (32) || nonce (24) || ct || tag (16).
/// The browser only opens key boxes (openKeyBox in web/js/proto.js); it never seals one.
Future<String> sealKeyBox({
  required List<int> recipientPk,
  required String circle,
  required int epoch,
  required String device,
  required List<int> key,
}) async {
  final eph = await X25519().newKeyPair();
  final ephPk = (await eph.extractPublicKey()).bytes;
  final shared = await X25519().sharedSecretKey(
    keyPair: eph,
    remotePublicKey: SimplePublicKey(recipientPk, type: KeyPairType.x25519),
  );
  final box = await _aead.encrypt(
    key,
    secretKey: await _boxKey(await shared.extractBytes(), ephPk, recipientPk),
    nonce: _aead.newNonce(),
    aad: _aad(circle, epoch, device),
  );
  return b64urlEncode([...ephPk, ...box.nonce, ...box.cipherText, ...box.mac.bytes]);
}

Future<Uint8List> openKeyBox({
  required DeviceKeyPair me,
  required String circle,
  required int epoch,
  required String device,
  required String box,
}) async {
  final b = b64urlDecode(box);
  if (b.length < 32 + 24 + 16) throw const FormatException('Key box too short');
  final ephPk = b.sublist(0, 32);
  final shared = await X25519().sharedSecretKey(
    keyPair: await me._pair(),
    remotePublicKey: SimplePublicKey(ephPk, type: KeyPairType.x25519),
  );
  final plain = await _aead.decrypt(
    SecretBox(b.sublist(56, b.length - 16), nonce: b.sublist(32, 56), mac: Mac(b.sublist(b.length - 16))),
    secretKey: await _boxKey(await shared.extractBytes(), ephPk, me.publicKey),
    aad: _aad(circle, epoch, device),
  );
  return Uint8List.fromList(plain);
}

// ------------------------------------------------------------- epoch labels

/// Highest epoch label accepted from a roster entry (epochs are int4 on the server; JS stays exact below 2^53).
const maxEpoch = 0x7fffffff;

/// The highest epoch a signed `invite` entry at that point in the chain may name for its key: the highest epoch an
/// earlier `enroll` or `keys` entry names, at least 1 (a new circle starts at 1 without a `keys` entry). The roster
/// cannot vouch for anything above it, so an `e` beyond it is ignored (the entry itself stays valid): one member, or an
/// app that signed a server label, cannot move everyone's key up to 2,000,000. Pure function of the entries,
/// the same in web/js/keys.js.
int inviteEpochCap(int claimedBefore) => claimedBefore > 1 ? claimedBefore : 1;

/// The epoch the roster proves for [key], or null. Proof is a commitment (`kc` = [keyCommitment]) that only a holder
/// of the key can make: first a `keys` entry, then a signed `invite` entry carrying `e` and `kc`, with `e` at most
/// [inviteEpochCap] at that point and not an epoch whose `keys` entry commits to another key. An epoch label from the
/// server or from a link never counts. Same as provenEpoch() in web/js/keys.js.
Future<int?> provenEpoch(RosterState st, List<int> key) async {
  if (st.anchorMissing) return null;
  final rotations = st.keyEntries.keys.toList()..sort();
  for (final e in rotations) {
    final kc = st.keyEntries[e]!.kc;
    if (kc != null && macEquals(kc, await keyCommitment(st.circle, e, key))) return e;
  }
  var claimed = 0;
  for (final x in st.entries) {
    final e = x.b['e'];
    if (x.op == 'invite') {
      final kc = x.b['kc'];
      if (e is int &&
          e >= 1 &&
          e <= maxEpoch &&
          e <= inviteEpochCap(claimed) &&
          st.keyEntries[e]?.kc == null &&
          kc is String &&
          macEquals(kc, await keyCommitment(st.circle, e, key))) {
        return e;
      }
    } else if ((x.op == 'enroll' || x.op == 'keys') && e is int && e > claimed) {
      claimed = e;
    }
  }
  return null;
}

/// Highest label an unproven key may carry: one above the highest epoch the roster names (a rotation whose `keys`
/// entry is still on its way), at least 2. Only checked for a key from an invite link, whose label came from the server.
int epochCeiling(RosterState st) => (st.claimedEpoch > 1 ? st.claimedEpoch : 1) + 1;

/// Held keys whose label the roster contradicts or does not back, mapped to the epoch the roster proves for them
/// (a key stored under a server-chosen label such as 1,000,000 would otherwise stay the sending key forever).
/// A key whose label matches its own `keys` entry is left alone; a key without proof is not moved, with one exception:
/// a key from an invite link ([fromLink]: its labels) whose server label lies above [epochCeiling] (an invite of an
/// older app names no epoch). That one moves to the lowest epoch it can be, never above what the roster names:
/// free (or holding the same key) and not committed to another key by a `keys` entry, so a later genuine rotation is
/// fetched and becomes the sending key.
/// Without such a slot it stays put. Labels are decided in ascending order. Same as epochRelabels() in web/js/keys.js.
Future<Map<int, int>> epochRelabels(RosterState st, Map<int, List<int>> keys, {Iterable<int> fromLink = const []}) async {
  if (st.anchorMissing) return const {};
  final out = <int, int>{};
  final link = fromLink.toSet();
  final taken = keys.keys.toSet();
  final labels = keys.keys.toList()..sort();
  for (final label in labels) {
    final key = keys[label]!;
    final own = st.keyEntries[label]?.kc;
    if (own != null && macEquals(own, await keyCommitment(st.circle, label, key))) continue;
    final e = await provenEpoch(st, key);
    if (e != null) {
      if (e != label) out[label] = e;
      continue;
    }
    final ceiling = epochCeiling(st);
    if (!link.contains(label) || st.entries.isEmpty || label <= ceiling) continue;
    for (var t = 1, top = inviteEpochCap(st.claimedEpoch); t <= top; t++) {
      final there = keys[t];
      if (st.keyEntries[t]?.kc != null) continue;
      if (there != null ? !_sameKey(there, key) : taken.contains(t)) continue;
      out[label] = t;
      taken.add(t);
      break;
    }
  }
  return out;
}

/// The epoch a signed `invite` entry of this device may name for its current key [key] held under [label], or null to
/// leave `e`/`kc` out (as an older app does). Never a label the roster does not back: not above [inviteEpochCap] for
/// the current chain and not contradicted by a `keys` entry, so a server label never ends up signed.
Future<int?> inviteEpochFor(RosterState st, int label, List<int> key) async {
  if (st.anchorMissing || label < 1) return null;
  final kc = st.keyEntries[label]?.kc;
  if (kc != null) return macEquals(kc, await keyCommitment(st.circle, label, key)) ? label : null;
  return label <= inviteEpochCap(st.claimedEpoch) ? label : null;
}

bool _sameKey(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

/// Epoch for a new circle key: one above everything the server, the roster (vouched epochs only, never a claimed
/// enrolment) and this device know, so a server that names a low epoch cannot make a device overwrite a key it
/// already holds. An honest server accepts only its own epoch + 1; a higher value then fails with a conflict
/// and the device fetches instead.
int nextEpoch({required int server, RosterState? roster, Iterable<int> local = const []}) {
  var top = server;
  if (roster != null && !roster.anchorMissing && roster.epoch > top) top = roster.epoch;
  for (final e in local) {
    if (e > top) top = e;
  }
  return top + 1;
}
