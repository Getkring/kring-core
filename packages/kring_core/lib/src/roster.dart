// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'b64.dart';
import 'mac_equals.dart';
import 'ed25519_strict.dart';
import 'roster_policy.dart';

/// The roster ("kringboek"): the signed membership log of a circle.
///
/// Without it, a malicious server could add its own device or hand out its own circle key. With it:
/// - each device has an Ed25519 signing key that never leaves it;
/// - every change is an entry signed by an existing member and chained to the previous entry's hash;
/// - an invitee signs its own entry with a one-time invite key from the link, which also pins the invite entry hash;
/// - circle keys are signed, and only accepted from the member the roster names for that epoch;
/// - members compare a "circle code" derived from the head (sent encrypted).
///
/// The server can only withhold entries, not forge or alter them, and withholding shows up in the circle code.

const _tag = 'kring-roster1|';
final _ed = Ed25519();

/// Signing key of a device (Ed25519).
class SignKeyPair {
  SignKeyPair._(this.seed, this.publicKey);

  /// 32 bytes; never leaves the device.
  final Uint8List seed;
  final Uint8List publicKey;

  static Future<SignKeyPair> generate() async {
    final kp = await _ed.newKeyPair();
    return fromSeed(await kp.extractPrivateKeyBytes());
  }

  static Future<SignKeyPair> fromSeed(List<int> seed) async {
    final kp = await _ed.newKeyPairFromSeed(seed);
    return SignKeyPair._(Uint8List.fromList(seed), Uint8List.fromList((await kp.extractPublicKey()).bytes));
  }

  Future<String> sign(List<int> message) async {
    final s = await _ed.sign(message, keyPair: await _ed.newKeyPairFromSeed(seed));
    return b64urlEncode(s.bytes);
  }

  String get pk => b64urlEncode(publicKey);
}

/// Strict Ed25519 verification, identical to verifySig() in web/js/roster.js (see ed25519_strict.dart): canonical
/// encodings, S < L, no small-order key, cofactorless.
Future<bool> verifySignature(String pk, List<int> message, String sig) async {
  try {
    final p = b64urlDecode(pk), s = b64urlDecode(sig);
    if (p.length != 32 || s.length != 64) return false;
    return await ed25519VerifyStrict(p, message, s);
  } catch (_) {
    return false;
  }
}

/// Largest integer both Dart and JavaScript read exactly (2^53 - 1). Integer fields outside ±this are invalid, so a
/// number can never mean one thing in the app and another in the browser.
const _maxSafeInt = 9007199254740991;

/// [v] as an integer field: a JSON integer (not `1.0` or `1e0`) within ±[_maxSafeInt], else null.
int? _safeInt(Object? v) => v is int && v >= -_maxSafeInt && v <= _maxSafeInt ? v : null;

/// Whether [s] holds an unpaired UTF-16 surrogate, raw or as a `\u` escape inside the JSON. Identical to
/// hasLoneSurrogate() in web/js/roster.js.
bool hasLoneSurrogate(String s) {
  bool lone(String x) {
    for (var i = 0; i < x.length; i++) {
      final c = x.codeUnitAt(i);
      if (c >= 0xD800 && c <= 0xDBFF && i + 1 < x.length) {
        final d = x.codeUnitAt(i + 1);
        if (d >= 0xDC00 && d <= 0xDFFF) {
          i++;
          continue;
        }
      }
      if (c >= 0xD800 && c <= 0xDFFF) return true;
    }
    return false;
  }

  if (lone(s)) return true;
  // escaped: only visible after decoding, in a key or a string value at any depth
  if (!s.contains(r'\u')) return false;
  bool walk(Object? v) => switch (v) {
        String x => lone(x),
        Map m => m.entries.any((e) => lone('${e.key}') || walk(e.value)),
        List l => l.any(walk),
        _ => false,
      };
  try {
    return walk(jsonDecode(s));
  } catch (_) {
    return false;
  }
}

Future<Uint8List> _sha(List<int> b) async => Uint8List.fromList((await Sha256().hash(b)).bytes);

/// One roster entry. [body] is the exact signed JSON and is never re-encoded.
class RosterEntry {
  RosterEntry(this.body, this.sigs) : b = _parse(body);

  /// Tolerates garbage from the server; verification rejects it.
  factory RosterEntry.fromJson(Map<String, Object?> j) => RosterEntry(
        j['b'] is String ? j['b'] as String : '',
        {
          if (j['s'] is Map)
            for (final e in (j['s'] as Map).entries)
              if (e.value is String) '${e.key}': e.value as String,
        },
      );

  static Map<String, Object?> _parse(String body) {
    try {
      final d = jsonDecode(body);
      return d is Map ? d.cast<String, Object?>() : const {};
    } catch (_) {
      return const {};
    }
  }

  final String body;

  /// Signatures: 'by' (author), 'self' (the new device), 'inv' (one-time invite key).
  final Map<String, String> sigs;
  final Map<String, Object?> b;

  int get n => _safeInt(b['n']) ?? -1;
  String get op => b['op'] is String ? b['op'] as String : '';
  String? get prev => b['prev'] is String ? b['prev'] as String : null;
  String get by => b['by'] is String ? b['by'] as String : '';

  List<int> get signed => utf8.encode('$_tag$body');

  Future<String> hash() async => b64urlEncode(await _sha(signed));

  Map<String, Object?> toJson() => {'b': body, 's': sigs};
}

/// A member according to the roster.
class RosterMember {
  RosterMember({required this.device, required this.box, required this.sig, required this.role, required this.addedBy, required this.n, this.verified = true, this.of});

  RosterMember withOf(String? v) => RosterMember(device: device, box: box, sig: sig, role: role, addedBy: addedBy, n: n, verified: verified, of: v);
  final String device;

  /// Public keys (b64url): X25519 for receiving circle keys, Ed25519 for signing.
  final String box, sig;
  final String role;
  final String addedBy;

  /// Entry number at which the member joined.
  final int n;

  /// false: carried over from a pre-roster circle without verification.
  final bool verified;

  /// For a watch: the device of the person it is linked to (same person), or null if standalone.
  final String? of;

  bool get isWatch => role == watchRole;
}

/// Role of a watch; it is managed by whoever added it ([RosterMember.addedBy]).
const watchRole = 'watch';

/// A `keys` entry: who distributed an epoch's circle key, to whom, and optionally a key commitment.
typedef KeysEntry = ({String by, Set<String> to, String? kc, int n});

/// Outcome of verifying a roster.
class RosterState {
  RosterState(this.circle);
  final String circle;
  final members = <String, RosterMember>{};

  /// Every member ever valid, including those who left: their old signatures stay valid.
  final ever = <String, RosterMember>{};
  final removed = <String>{};

  /// Per removed device, the highest epoch recorded at its removal; its key boxes for later epochs are never trusted.
  final removedEpoch = <String, int>{};
  final invites = <String, ({String by, int uses, int used, int exp, int n, String? role})>{};
  final hashes = <String>[];

  /// Highest epoch the roster vouches for (a `keys` entry or a verified enrolment).
  int epoch = 0;

  /// Highest epoch mentioned by any accepted entry, verified or not. Only bounds how far ahead a current member's
  /// key box may be; never blocks anything.
  int claimedEpoch = 0;

  /// The `keys` entries by epoch.
  final keyEntries = <int, KeysEntry>{};

  /// Invites revoked in a `keys` entry (`revoke`: invite keys). A join on one no longer counts; older apps ignore the
  /// field, so for them nothing changes.
  final revokedInvites = <String>{};

  /// Entry number of the latest effective removal, or null.
  int? lastRemoveN;

  /// Latest entry time (`t`) in the chain: a lower bound for "now" that no single member can move backwards.
  int lastT = 0;

  /// The trusted head (invite link or QR approval) is not in the verified chain: the server shows a different
  /// roster, so the state holds no members.
  bool anchorMissing = false;
  int get n => hashes.length - 1;
  String? get head => hashes.isEmpty ? null : hashes.last;

  /// The valid entries, in order.
  final entries = <RosterEntry>[];

  /// [epoch] right after each valid entry (same index as [entries]): how far the roster vouched for circle keys at that
  /// point. An anchor only covers a device's newest key if the roster had reached that key's epoch there.
  final epochAt = <int>[];

  /// Entries skipped as invalid. They block nothing (a forgery cannot lock the roster) but stay visible as
  /// evidence of an attempt. [harmless]: a genuine duplicate or late entry by a member; no alarm.
  final rejected = <({String hash, int n, String reason, bool harmless})>[];

  /// Entries kept in the chain without effect because the author may not make that change (e.g. a watch removing
  /// someone). Rejecting them would break later entries of existing rosters.
  final ignored = <({int n, String reason})>[];
  List<String> get problems => [for (final r in rejected) if (!r.harmless) 'entry ${r.n + 1}: ${r.reason}'];
  bool get ok => rejected.every((r) => r.harmless);

  /// A member was removed without a newer circle key: rotate, and stop sending under the old key.
  bool get rekeyPending => lastRemoveN != null && !keyEntries.values.any((k) => k.n > lastRemoveN!);

  /// Rejected entries at the next position, which the server must be told a new entry replaces.
  List<String> get overruled => [for (final r in rejected) if (r.n == n + 1) r.hash];

  /// Linked watches → the device of their person.
  Map<String, String> get companions => {
        for (final m in members.values)
          if (m.isWatch && m.of != null) m.device: m.of!,
      };

  /// Members that could not be verified (pre-roster circle, key missing).
  Iterable<RosterMember> get unverified => members.values.where((m) => !m.verified);

  /// Migration: members of a pre-roster circle enrol with proof of the newest circle key (after a removal, only a
  /// key the departed member lacks). New circles have no enrolment; a seal (self-`confirm` with `seal: true`)
  /// closes it for good.
  bool enrollOpen = true;
  int minEnrollEpoch = 0;

  /// Per watch, the member who last confirmed it, if that is not its manager. Under an earlier rule a `confirm` made
  /// the confirmer the manager; that only still decides (1) which leaver takes the watch along and (2) that such a
  /// confirmer's `link` stays in the chain without effect. Both keep existing rosters verifying to the same members;
  /// management itself ([RosterMember.addedBy], `link`) never moves.
  final _confirmedBy = <String, String>{};

  /// Circle code: the same 20 digits for everyone with the same roster.
  Future<String> code() async => head == null ? '' : circleCode(circle, n, head!);
}

/// "4821 7730 1956 0344 1180": digits from the head entry's hash.
Future<String> circleCode(String circle, int n, String head) async =>
    _digits(await _sha(utf8.encode('kring-code1|$circle|$n|$head')), 5);

/// A device's 12-digit safety code, for comparing in person.
Future<String> deviceCode(String sigPk) async => _digits(await _sha(utf8.encode('kring-fp1|$sigPk')), 3);

/// 16-byte b64url fingerprint of a device's two public keys, for a QR code, so the server cannot swap them.
Future<String> keyFingerprint(String boxPk, String sigPk) async =>
    b64urlEncode((await _sha(utf8.encode('kring-fp1|$boxPk|$sigPk'))).sublist(0, 16));

String _digits(Uint8List h, int groups) => [
      for (var i = 0; i < groups; i++) ((h[2 * i] << 8 | h[2 * i + 1]) % 10000).toString().padLeft(4, '0'),
    ].join(' ');

Future<String> _enrollMac(List<int> key, String circle, String dev, String box, String sig) async {
  final mac = await Hmac.sha256().calculateMac(utf8.encode('kring-enroll1|$circle|$dev|$box|$sig'), secretKey: SecretKey(key));
  return b64urlEncode(mac.bytes);
}

/// Verifies a roster from start to end. Invalid entries are skipped and recorded; at a contested position the
/// first valid entry wins.
///
/// [keys]: circle keys held (epoch → key), to verify enrolments. [trustedHead]: entry hash vouched for by a known
/// member (invite link or QR); up to it only the chain leading there counts. If it is not in the verified chain,
/// [RosterState.anchorMissing] is set and no members are returned (fail closed).
Future<RosterState> verifyRoster(String circle, List<RosterEntry> entries, {Map<int, List<int>> keys = const {}, String? trustedHead}) async {
  final st = RosterState(circle);
  final byHash = <String, RosterEntry>{};
  for (final e in entries) {
    byHash[await e.hash()] = e;
  }
  final trusted = <String>{};
  var trustedN = -1;
  if (trustedHead != null && byHash.containsKey(trustedHead)) {
    trustedN = byHash[trustedHead]!.n;
    String? h = trustedHead;
    while (h != null && byHash.containsKey(h) && trusted.add(h)) {
      h = byHash[h]!.prev;
    }
  }
  final seen = <String>{};
  for (final e in entries) {
    final h = await e.hash();
    // A lone UTF-16 surrogate becomes U+FFFD when signed, so two different bodies would share one hash and signature.
    // Such a body is rejected before it counts as seen: the variant that was really signed can still follow.
    if (hasLoneSurrogate(e.body)) {
      st.rejected.add((hash: h, n: e.n, reason: RosterReject.incomplete, harmless: false));
      continue;
    }
    if (!seen.add(h)) continue;
    String? reason;
    if (trustedHead != null && trustedN < 0) {
      reason = RosterReject.trustedStartMissing;
    } else if (e.n >= 0 && e.n <= trustedN && !trusted.contains(h)) {
      reason = RosterReject.notInvitersBook;
    } else {
      try {
        reason = await _check(st, e, st.n + 1, keys, trusted.contains(h));
      } catch (_) {
        reason = RosterReject.incomplete;
      }
    }
    if (reason != null) {
      final harmless = reason == RosterReject.notInvitersBook ? await _harmlessOffChain(st, e) : await _harmless(st, e, reason);
      st.rejected.add((hash: h, n: e.n, reason: reason, harmless: harmless));
      continue;
    }
    st.hashes.add(h);
    st.entries.add(e);
    st.epochAt.add(st.epoch);
    final t = e.b['t'];
    if (t is int && t > st.lastT) st.lastT = t;
  }
  if (trustedHead != null && !st.hashes.contains(trustedHead)) {
    // the vouched-for entry is missing or invalid: trust nothing
    final out = RosterState(circle)..anchorMissing = true;
    out.rejected.addAll([for (final r in st.rejected) (hash: r.hash, n: r.n, reason: r.reason, harmless: false)]);
    for (final e in st.entries) {
      out.rejected.add((hash: await e.hash(), n: e.n, reason: RosterReject.trustedStartMissing, harmless: false));
    }
    return out;
  }
  return st;
}

/// Roles a device may claim for itself (invite, enrolment, phone number). Anything else, such as a self-declared
/// `admin`, becomes a plain member without breaking the chain.
const _selfRoles = {'member', 'child'};

String _safeRole(Object? declared) => declared is String && _selfRoles.contains(declared) ? declared : 'member';

/// Clock tolerance when checking invite expiry against other members' entry times.
const _inviteSkewMs = 24 * 3600 * 1000;

/// Stable codes for why [verifyRoster] rejected ([RosterState.rejected]) or ignored ([RosterState.ignored]) an entry.
/// Local only (never on the wire); apps translate them. Older app versions stored Dutch sentences: see [legacy].
abstract final class RosterReject {
  static const trustedStartMissing = 'trusted_start_missing';
  static const notInvitersBook = 'not_inviters_book';
  static const incomplete = 'incomplete';
  static const otherCircle = 'other_circle';
  static const badOrder = 'bad_order';
  static const brokenChain = 'broken_chain';
  static const secondStart = 'second_start';
  static const badSignature = 'bad_signature';
  static const enrollClosed = 'enroll_closed';
  static const duplicate = 'duplicate';
  static const oldKey = 'old_key';
  static const fakeKey = 'fake_key';
  static const inviteByOutsider = 'invite_by_outsider';
  static const invalidInvite = 'invalid_invite';
  static const unknownInvite = 'unknown_invite';
  static const inviteUsed = 'invite_used';
  static const inviteExpired = 'invite_expired';
  static const badInviteSignature = 'bad_invite_signature';
  static const badDeviceSignature = 'bad_device_signature';
  static const addedByOutsider = 'added_by_outsider';
  static const addedByWatch = 'added_by_watch';
  static const watchNotLinked = 'watch_not_linked';
  static const invalidConfirm = 'invalid_confirm';
  static const keysMismatch = 'keys_mismatch';
  static const removedByOutsider = 'removed_by_outsider';
  static const invalidPairing = 'invalid_pairing';
  static const keyByOutsider = 'key_by_outsider';
  static const invalidKey = 'invalid_key';
  static const keyForOutsider = 'key_for_outsider';
  static const unknownEntry = 'unknown_entry';

  /// Reasons for [RosterState.ignored] entries (kept in the chain without effect).
  static const confirmedByWatch = 'confirmed_by_watch';
  static const removedWithoutRight = 'removed_without_right';
  static const linkedByConfirmer = 'linked_by_confirmer';

  /// Every rejection code.
  static const all = {trustedStartMissing, notInvitersBook, incomplete, otherCircle, badOrder, brokenChain, secondStart, badSignature, enrollClosed, duplicate, oldKey, fakeKey, inviteByOutsider, invalidInvite, unknownInvite, inviteUsed, inviteExpired, badInviteSignature, badDeviceSignature, addedByOutsider, addedByWatch, watchNotLinked, invalidConfirm, keysMismatch, removedByOutsider, invalidPairing, keyByOutsider, invalidKey, keyForOutsider, unknownEntry};

  /// Dutch sentences that app versions before December 2026 used as codes (e.g. in the local rejected-entry log).
  static const legacy = {
    'vertrouwd begin ontbreekt': trustedStartMissing,
    'hoort niet bij het kringboek van wie jou uitnodigde': notInvitersBook,
    'onvolledig': incomplete,
    'hoort niet bij deze kring': otherCircle,
    'volgorde klopt niet': badOrder,
    'keten gebroken': brokenChain,
    'tweede begin': secondStart,
    'handtekening klopt niet': badSignature,
    'inschrijven kan niet in deze kring': enrollClosed,
    'dubbel': duplicate,
    'ingeschreven met een oude kringsleutel': oldKey,
    'geen echte kringsleutel': fakeKey,
    'uitnodiging van iemand buiten de kring': inviteByOutsider,
    'ongeldige uitnodiging': invalidInvite,
    'onbekende uitnodiging': unknownInvite,
    'uitnodiging al opgebruikt': inviteUsed,
    'uitnodiging verlopen': inviteExpired,
    'handtekening van de uitnodiging klopt niet': badInviteSignature,
    'handtekening van het toestel klopt niet': badDeviceSignature,
    'toegevoegd door iemand buiten de kring': addedByOutsider,
    'toegevoegd door een horloge': addedByWatch,
    'horloge niet door die persoon gekoppeld': watchNotLinked,
    'ongeldige bevestiging': invalidConfirm,
    'sleutels komen niet overeen': keysMismatch,
    'verwijderd door iemand buiten de kring': removedByOutsider,
    'ongeldige koppeling': invalidPairing,
    'kringsleutel van iemand buiten de kring': keyByOutsider,
    'ongeldige kringsleutel': invalidKey,
    'kringsleutel voor een toestel buiten de kring': keyForOutsider,
    'onbekende regel': unknownEntry,
    'bevestiging door een horloge': confirmedByWatch,
    'verwijderd door een toestel dat dat niet mag': removedWithoutRight,
  };

  /// [code] as a current code: legacy Dutch sentences mapped, anything else unchanged.
  static String normalize(String code) => legacy[code] ?? code;
}

/// Rejection reasons that are not forgery when the entry is genuinely from a (former) member: a late or repeated
/// entry. No alarm; an entry from a non-member, or with different keys, still raises one.
const _raceReasons = {RosterReject.badOrder, RosterReject.brokenChain, RosterReject.duplicate, RosterReject.secondStart};

/// A late or repeated entry is harmless only when it could not change anything wherever it landed: an `add`,
/// `enroll` or `confirm` of a device with exactly the keys it has (or had), or a `remove` of a device that is not a
/// member. Signed by that device itself or by a (former) member as author. Anything else from a former member (a
/// removal of a current member, a circle key, an invite) stays an alarm, even when it lost the race for its position.
Future<bool> _harmless(RosterState st, RosterEntry e, String reason) async {
  if (!_raceReasons.contains(reason) || e.b['c'] != st.circle) return false;
  final b = e.b, dev = b['dev'];
  if (dev is! String) return false;
  final by = b['by'];
  final author = by is String ? st.ever[by] : null;
  Future<bool> byAuthor() async => author != null && await verifySignature(author.sig, e.signed, e.sigs['by'] ?? '');
  if (e.op == 'remove') return !st.members.containsKey(dev) && await byAuthor();
  if (e.op != 'add' && e.op != 'enroll' && e.op != 'confirm') return false;
  // re-added with exactly the member's current keys
  final m = st.members[dev];
  if (m != null && (m.box != b['box'] || m.sig != b['sig'])) return false;
  final self = m ?? st.ever[dev];
  if (self == null || self.box != b['box'] || self.sig != b['sig']) return false;
  if (await verifySignature(self.sig, e.signed, e.sigs['self'] ?? e.sigs['by'] ?? '')) return true;
  return byAuthor();
}

/// An entry outside the trusted chain (before the invite a new member joined on) is harmless only when it could not
/// have had any effect in any branch: an `add` or `enroll` of a device that, at the fork point on the trusted chain,
/// is already a member with exactly these keys, signed as [_harmless] demands of a duplicate. Such an entry is a
/// duplicate wherever it lands, so a fork made of it changes no one's roster. It must hang directly off the trusted
/// chain (a fork of length 1): anything built on another off-chain entry, and every entry with an effect (another
/// device or other keys, a removal, a circle key, an invite, a confirmation), stays an alarm, so the server cannot
/// use this to hide a real fork from a new member.
Future<bool> _harmlessOffChain(RosterState st, RosterEntry e) async {
  final b = e.b;
  final n = _safeInt(b['n']), dev = b['dev'];
  if (b['c'] != st.circle || (e.op != 'add' && e.op != 'enroll') || dev is! String || n == null || n < 1) return false;
  // the fork point must be on the trusted chain, already verified (entries arrive in any order)
  if (n - 1 >= st.hashes.length || b['prev'] != st.hashes[n - 1]) return false;
  // a member since before the fork point: still a member now with an add at or before n - 1 means it was one then,
  // with the same keys (keys only change through a new add, which would move m.n past the fork point)
  final m = st.members[dev];
  if (m == null || m.n >= n || m.box != b['box'] || m.sig != b['sig']) return false;
  return _harmless(st, e, RosterReject.duplicate);
}

/// Integer fields besides v, n and t (`e`: epoch in enroll, keys and invite entries).
const _intFields = ['e', 'uses', 'exp'];

Future<String?> _check(RosterState st, RosterEntry e, int i, Map<int, List<int>> keys, bool trusted) async {
  final b = e.b;
  // Strict types, the same in web/js/roster.js: integers are JSON integers within ±2^53 (1.0, 1e0 or 2^63 mean
  // something else in JS), keys and ids are strings. Everything is validated before the state changes, so a rejected
  // entry never has an effect.
  if (_safeInt(b['v']) != 1 || b['c'] != st.circle) return RosterReject.otherCircle;
  if (_safeInt(b['n']) != i) return RosterReject.badOrder;
  if (b['prev'] != st.head) return RosterReject.brokenChain;
  final by = b['by'], t = _safeInt(b['t']);
  if (by is! String || t == null) return RosterReject.incomplete;
  // every other integer field, whatever the op: present means a safe integer, or the whole entry is invalid
  for (final k in _intFields) {
    if (b[k] != null && _safeInt(b[k]) == null) return RosterReject.incomplete;
  }
  final author = st.members[by];
  final dev = b['dev'], box = b['box'], sig = b['sig'];
  final hasKeys = dev is String && box is String && sig is String;
  Future<bool> sigBy(String pk) => verifySignature(pk, e.signed, e.sigs['by'] ?? '');

  switch (e.op) {
    case 'create':
      if (i != 0) return RosterReject.secondStart;
      if (!hasKeys) return RosterReject.incomplete;
      if (dev != by || !await sigBy(sig)) return RosterReject.badSignature;
      st.enrollOpen = false;
      _add(st, by, b, 'admin', by, i);
    case 'enroll':
      if (!st.enrollOpen) return RosterReject.enrollClosed;
      if (!hasKeys) return RosterReject.incomplete;
      if (dev != by || !await sigBy(sig)) return RosterReject.badSignature;
      if (st.members.containsKey(by)) return RosterReject.duplicate;
      final ep = _safeInt(b['e']);
      if (ep == null) return RosterReject.incomplete;
      if (ep < st.epoch || ep < st.minEnrollEpoch) return RosterReject.oldKey;
      final key = keys[ep];
      bool verified;
      if (key != null) {
        if (!macEquals(b['mac'], await _enrollMac(key, st.circle, by, box, sig))) return RosterReject.fakeKey;
        verified = true;
      } else {
        verified = trusted;
      }
      // Only a key-verified enrolment moves the epoch; otherwise a server device could enrol at epoch 1,000,000
      // and make every real rotation look stale.
      if (key != null && ep > st.epoch) st.epoch = ep;
      if (ep > st.claimedEpoch) st.claimedEpoch = ep;
      _add(st, by, b, _safeRole(b['role']), by, i, verified: verified);
    case 'invite':
      if (author == null || !author.verified || author.isWatch) return RosterReject.inviteByOutsider;
      if (!await sigBy(author.sig)) return RosterReject.badSignature;
      final ipk = b['ipk'];
      if (ipk is! String || st.invites.containsKey(ipk)) return RosterReject.invalidInvite;
      final uses = b['uses'] == null ? 1 : _safeInt(b['uses']), exp = b['exp'] == null ? 0 : _safeInt(b['exp']);
      if (uses == null || exp == null) return RosterReject.incomplete;
      // the inviter fixes the invitee's role (null: older invite, role from the add)
      final role = b['role'] == null ? null : _safeRole(b['role']);
      st.invites[ipk] = (by: by, uses: uses, used: 0, exp: exp, n: i, role: role);
    case 'add':
      if (!hasKeys) return RosterReject.incomplete;
      if (st.members.containsKey(dev)) return RosterReject.duplicate;
      final ipk = b['inv'];
      if (ipk is String) {
        // self-added with an invite: signed by the invite key and the device key
        final inv = st.invites[ipk];
        if (inv == null) return RosterReject.unknownInvite;
        if (inv.used >= inv.uses || st.revokedInvites.contains(ipk)) return RosterReject.inviteUsed;
        // For role invites the joiner's time is raised to the roster's latest time, so a back-dated join on an
        // expired link fails. Older invites keep the old rule so existing rosters stay valid.
        final floor = st.lastT - _inviteSkewMs;
        final when = inv.role != null && floor > t ? floor : t;
        if (inv.exp > 0 && when > inv.exp) return RosterReject.inviteExpired;
        if (by != dev) return RosterReject.incomplete;
        if (!await verifySignature(ipk, e.signed, e.sigs['inv'] ?? '')) return RosterReject.badInviteSignature;
        if (!await verifySignature(sig, e.signed, e.sigs['self'] ?? '')) return RosterReject.badDeviceSignature;
        st.invites[ipk] = (by: inv.by, uses: inv.uses, used: inv.used + 1, exp: inv.exp, n: inv.n, role: inv.role);
        // the role comes from the inviter, never from the joiner
        _add(st, dev, b, inv.role ?? _safeRole(b['role']), inv.by, i);
      } else {
        // added by a member (new device, web dashboard)
        if (author == null || !author.verified) return RosterReject.addedByOutsider;
        if (!await sigBy(author.sig)) return RosterReject.badSignature;
        if (author.isWatch) return RosterReject.addedByWatch;
        // only a person can link a watch, and only to themselves
        if (b['role'] == watchRole && b['of'] != null && b['of'] != by) return RosterReject.watchNotLinked;
        // a phone admitted via the number is at most a member or child; only an admin makes an admin
        // (otherwise any member, or an unproven phone, could mint one that revokes others' invites)
        final role = b['via'] == 'phone' ? _safeRole(b['role']) : (b['role'] is String ? b['role'] as String : 'member');
        _add(st, dev, b, role == 'admin' && author.role != 'admin' ? 'member' : role, by, i);
      }
    case 'confirm':
      // a member vouches for a carried-over member (scanned its QR)
      final m = st.members[dev];
      if (author == null || !author.verified || m == null) return RosterReject.invalidConfirm;
      if (!await sigBy(author.sig)) return RosterReject.badSignature;
      if (sig != m.sig || box != m.box) return RosterReject.keysMismatch;
      if (author.isWatch && dev != by) {
        // a watch confirms nobody; the entry stays in the chain without effect
        st.ignored.add((n: i, reason: RosterReject.confirmedByWatch));
        break;
      }
      // A confirmation verifies; it never changes who manages the member.
      st.members[dev as String] = st.ever[dev] = RosterMember(device: dev, box: m.box, sig: m.sig, role: m.role, addedBy: m.addedBy, n: m.n, of: m.of);
      if (by == m.addedBy) {
        st._confirmedBy.remove(dev);
      } else {
        st._confirmedBy[dev] = by;
      }
      // Seal: a self-`confirm` with `seal: true` closes enrolment for good; a `confirm` so older apps
      // accept it.
      if (b['seal'] == true && dev == by && !author.isWatch) st.enrollOpen = false;
    case 'remove':
      if (dev is! String) return RosterReject.incomplete;
      final signer = author ?? (by == dev ? st.members[dev] : null);
      if (signer == null) return RosterReject.removedByOutsider;
      if (!await sigBy(signer.sig)) return RosterReject.badSignature;
      if (by != dev && (!signer.verified || signer.isWatch)) {
        // only a verified, non-watch member may remove someone else; kept without effect
        st.ignored.add((n: i, reason: RosterReject.removedWithoutRight));
        break;
      }
      _remove(st, dev, i);
    case 'link':
      // Link a watch ({of}) or unlink it ({of: null}): only its manager, and only to themselves, so nobody can
      // take over a child's watch.
      final w = st.members[dev];
      if (author == null || !author.verified || author.isWatch || w == null || !w.isWatch) return RosterReject.invalidPairing;
      if (!await sigBy(author.sig)) return RosterReject.badSignature;
      final of = b['of'];
      bool may(String manager) => of != null ? of == by && by == manager : by == w.of || by == manager;
      if (!may(w.addedBy)) {
        // Under an earlier rule a confirmer became the manager and could link: such an entry stays in the chain without effect.
        if (may(st._confirmedBy[dev] ?? w.addedBy)) {
          st.ignored.add((n: i, reason: RosterReject.linkedByConfirmer));
          break;
        }
        return of != null ? RosterReject.watchNotLinked : RosterReject.invalidPairing;
      }
      st.members[dev as String] = st.ever[dev] = w.withOf(of as String?);
    case 'keys':
      if (author == null || !author.verified || author.isWatch) return RosterReject.keyByOutsider;
      if (!await sigBy(author.sig)) return RosterReject.badSignature;
      final ep = _safeInt(b['e']), to = b['to'];
      if (ep == null || to is! List || ep <= st.epoch) return RosterReject.invalidKey;
      for (final d in to) {
        if (d is! String || !st.members.containsKey(d)) return RosterReject.keyForOutsider;
      }
      final kc = b['kc'];
      // revoking invites rides along with the new key: only the inviter's own invites, or any as an admin;
      // anything else in the list is ignored, never a reason to reject the key
      final revoke = b['revoke'];
      if (revoke is List) {
        for (final ipk in revoke) {
          final inv = ipk is String ? st.invites[ipk] : null;
          if (inv != null && (inv.by == by || author.role == 'admin')) st.revokedInvites.add(ipk as String);
        }
      }
      st.epoch = ep;
      if (ep > st.claimedEpoch) st.claimedEpoch = ep;
      st.keyEntries[ep] = (by: by, to: {for (final d in to) d as String}, kc: kc is String ? kc : null, n: i);
    default:
      return RosterReject.unknownEntry;
  }
  return null;
}

void _remove(RosterState st, String dev, int n) {
  void gone(String d) {
    st.members.remove(d);
    st.removed.add(d);
    st.removedEpoch[d] = st.epoch;
  }

  gone(dev);
  // A leaver's managed watches go too; watches linked to them but managed by others become standalone. "Managed"
  // here still counts a confirmer under that earlier rule, so existing rosters keep exactly the same members.
  for (final m in st.members.values.toList()) {
    if (!m.isWatch) continue;
    if ((st._confirmedBy[m.device] ?? m.addedBy) == dev) {
      gone(m.device);
    } else if (m.of == dev) {
      st.members[m.device] = st.ever[m.device] = m.withOf(null);
    }
  }
  st.minEnrollEpoch = st.epoch + 1;
  st.lastRemoveN = n;
}

/// Only called after [_check] validated dev, box and sig as strings (and `of` for a watch).
void _add(RosterState st, String dev, Map<String, Object?> b, String role, String by, int n, {bool verified = true}) {
  st.removed.remove(dev);
  st.removedEpoch.remove(dev);
  st._confirmedBy.remove(dev);
  final of = b['of'];
  st.members[dev] = st.ever[dev] = RosterMember(
      device: dev, box: b['box'] as String, sig: b['sig'] as String, role: role, addedBy: by, n: n, verified: verified, of: role == watchRole && of is String ? of : null);
}

// ------------------------------------------------------------ writing

/// Builds the next entry after [st] and signs it.
Future<RosterEntry> rosterEntry(
  RosterState st,
  String op,
  String by,
  Map<String, Object?> fields, {
  required SignKeyPair signer,
  SignKeyPair? self,
  SignKeyPair? invite,
  DateTime? now,
}) async {
  final body = jsonEncode({
    'v': 1,
    'c': st.circle,
    'n': st.n + 1,
    'prev': st.head,
    't': (now ?? DateTime.now()).millisecondsSinceEpoch,
    'op': op,
    'by': by,
    ...fields,
  });
  final msg = utf8.encode('$_tag$body');
  return RosterEntry(body, {
    if (invite == null) 'by': await signer.sign(msg),
    if (invite != null) 'inv': await invite.sign(msg),
    if (self != null) 'self': await self.sign(msg),
  });
}

/// Fields of an own enrolment: proof of holding the circle key of [epoch], which the server lacks.
Future<Map<String, Object?>> enrollFields(String circle, String dev, String box, String sig, int epoch, List<int> key) async =>
    {'dev': dev, 'box': box, 'sig': sig, 'e': epoch, 'mac': await _enrollMac(key, circle, dev, box, sig)};

// ------------------------------------------------------- circle keys

/// Signed message under a key box: who gave which circle key to whom.
List<int> keyBoxMessage(String circle, int epoch, String device, String box) => utf8.encode('kring-kb1|$circle|$epoch|$device|$box');

Future<String> signKeyBox(SignKeyPair me, String circle, int epoch, String device, String box) => me.sign(keyBoxMessage(circle, epoch, device, box));

/// Circle key commitment (`kc` in a `keys` entry). Recipients check the opened key against it, so a member cannot
/// hand out different keys. It is a plain hash that the server can read and copy, so it proves nothing about the
/// roster around it; that is what [keyAnchors] are for.
Future<String> keyCommitment(String circle, int epoch, List<int> key) async =>
    b64urlEncode(await _sha([...utf8.encode('kring-kc1|$circle|$epoch|'), ...key]));

/// One value of `ka` in a `keys` entry: a MAC under the circle key of epoch [under] over the entry's place in the
/// chain ([n], [prev]), its author and its epoch. Only a holder of that key can make it, and `prev` fixes every entry
/// before it, so it cannot be moved into another roster.
Future<String> keyAnchorMac(List<int> key, String circle, {required int n, required String? prev, required String by, required int epoch, required int under}) async {
  final mac = await Hmac.sha256().calculateMac(utf8.encode('kring-ka1|$circle|$n|$prev|$by|$epoch|$under'), secretKey: SecretKey(key));
  return b64urlEncode(mac.bytes);
}

/// The `ka` field of the `keys` entry that [by] writes right after [st] for [epoch]: a [keyAnchorMac] under the new
/// key and under the newest older key in [keys] (epoch → key). A device that holds either key and no roster of its
/// own (reinstall with a backup) recognises the genuine roster by it ([commitmentAnchor]). Verifiers that do not know
/// the field ignore it.
Future<Map<String, String>> keyAnchors(RosterState st, String by, int epoch, Map<int, List<int>> keys) async {
  final older = keys.keys.where((e) => e < epoch).fold(-1, (a, b) => a > b ? a : b);
  return {
    for (final under in [epoch, older])
      if (keys[under] case final key?) '$under': await keyAnchorMac(key, st.circle, n: st.n + 1, prev: st.head, by: by, epoch: epoch, under: under),
  };
}

/// Whether a key box may be accepted. The signer must be a verified roster member that is neither a watch nor a web
/// dashboard, not suspect by [rosterPolicy] (nor the epoch's `keys` entry), and:
/// - if the epoch's `keys` entry names this device: only that entry's author;
/// - a current member: a recorded epoch, or at most one ahead of [localEpoch];
/// - a former member: only epochs recorded before its removal.
/// Nothing is trusted while the anchor is missing.
Future<bool> keyBoxTrusted(RosterState st, String circle, int epoch, String device, String box,
    {required String? by, required String? sig, int localEpoch = 0}) async {
  if (by == null || sig == null || st.anchorMissing) return false;
  final m = st.ever[by];
  // a web dashboard only reads: it never hands out a circle key
  if (m == null || !m.verified || m.isWatch || m.role == 'viewer') return false;
  if (!await verifySignature(m.sig, keyBoxMessage(circle, epoch, device, box), sig)) return false;
  // local policy (roster_policy.dart): nothing from a suspect device, nor any box of a key a suspect entry introduced
  final policy = rosterPolicy(st);
  if (policy.isSuspect(by) || policy.suspectEpoch(st, epoch)) return false;
  final k = st.keyEntries[epoch];
  if (k != null && k.to.contains(device)) return k.by == by;
  if (st.members[by]?.sig == m.sig) {
    if (k != null) return true;
    final known = [st.epoch, st.claimedEpoch, localEpoch].reduce((a, b) => a > b ? a : b);
    return epoch <= known + 1;
  }
  final until = st.removedEpoch[by];
  return until != null && epoch <= until;
}

/// Whether the roster is anchored for this device: it contains the trusted head (invite link or QR), or an entry
/// signed by this device's own key, which the server cannot forge a chain around. Unanchored, no circle keys may
/// be accepted. A device without either can still anchor on a key it holds ([commitmentAnchor]).
///
/// [newest]: the newest circle key epoch this device holds while it has no roster of its own yet (reinstall from a
/// backup). An own entry or trusted head only proves the chain up to itself; whatever follows is the server's word.
/// Such a device already knows a later state of the circle (the key of [newest]), so an anchor counts only where the
/// roster had reached that epoch ([RosterState.epochAt]). Otherwise the server could show it a fork from before a
/// removal, in which the removed member hands out the next key. null: no such limit (the device keeps a roster).
Future<bool> rosterAnchored(RosterState st, {required String device, required String sigPk, String? trustedHead, int? newest}) async {
  if (st.anchorMissing || st.entries.isEmpty) return false;
  bool covers(int i) => newest == null || (i < st.epochAt.length && st.epochAt[i] >= newest);
  if (trustedHead != null) {
    final i = st.hashes.indexOf(trustedHead);
    if (i >= 0 && covers(i)) return true;
  }
  for (var i = st.entries.length - 1; i >= 0; i--) {
    if (!covers(i)) break;
    final e = st.entries[i];
    if (e.by == device && e.sigs['by'] != null && await verifySignature(sigPk, e.signed, e.sigs['by']!)) return true;
    if (e.b['dev'] == device && e.b['sig'] == sigPk && e.sigs['self'] != null && await verifySignature(sigPk, e.signed, e.sigs['self']!)) return true;
  }
  return false;
}

/// Hash of the latest `keys` entry that carries a key anchor (`ka`, [keyAnchorMac]) made with a key this device
/// trusts ([genuine], epoch → key: own backup, invite link or QR approval), or null; it anchors the roster up to there.
/// The key commitment (`kc`) alone never anchors: the server can copy that hash into a roster of its own.
/// [newest]: as in [rosterAnchored], only an entry where the roster had reached that epoch counts, and only an anchor
/// under that key or a newer one: an older key is also held by whoever was removed since, who could anchor a fork with it.
Future<String?> commitmentAnchor(RosterState st, Map<int, List<int>> genuine, {int? newest}) async {
  var best = -1;
  for (final k in st.keyEntries.entries) {
    final n = k.value.n;
    if (n <= best || n >= st.entries.length) continue;
    if (newest != null && (n >= st.epochAt.length || st.epochAt[n] < newest)) continue;
    final e = st.entries[n], ka = e.b['ka'];
    if (ka is! Map) continue;
    for (final g in genuine.entries) {
      if (newest != null && g.key < newest) continue;
      final mac = ka['${g.key}'];
      if (!macEquals(mac, await keyAnchorMac(g.value, st.circle, n: n, prev: e.prev, by: e.by, epoch: k.key, under: g.key))) continue;
      best = n;
      break;
    }
  }
  return best < 0 ? null : st.hashes[best];
}

// ------------------------------------------------------------- pairing

/// Approval of a new device, authenticated with the secret from its QR, so it comes from the scanner, not the server.
Future<String> approvalMac(List<int> secret, String circle, int epoch, String box, String entryHash) async {
  final mac = await Hmac.sha256().calculateMac(utf8.encode('kring-approve1|$circle|$epoch|$box|$entryHash'), secretKey: SecretKey(secret));
  return b64urlEncode(mac.bytes);
}

/// QR of a new device: `kring-dev:<device>.<secret>.<fingerprint>`.
class DeviceCode {
  DeviceCode(this.device, this.secret, this.fingerprint);
  final String device;
  final Uint8List secret;
  final String fingerprint;

  static const prefix = 'kring-dev:';

  @override
  String toString() => '$prefix$device.${b64urlEncode(secret)}.$fingerprint';

  static DeviceCode? tryParse(String s) {
    final m = RegExp(r'^kring-dev:([0-9a-fA-F-]{36})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{22})$').firstMatch(s.trim());
    if (m == null) return null;
    final secret = b64urlDecode(m.group(2)!);
    return secret.length == 32 ? DeviceCode(m.group(1)!.toLowerCase(), secret, m.group(3)!) : null;
  }
}

/// Short form of an entry hash (16 bytes) for an invite link.
String entryShortHash(String hash) => b64urlEncode(b64urlDecode(hash).sublist(0, 16));

/// Entry number of the link's invite, or null if the served roster lacks it (forged).
Future<int?> inviteAnchor(List<RosterEntry> entries, String invitePk, String entryHash) async =>
    (await inviteAnchorEntry(entries, invitePk, entryHash))?.n;

/// The invite entry from the link; its hash is the [trustedHead].
Future<RosterEntry?> inviteAnchorEntry(List<RosterEntry> entries, String invitePk, String entryHash) async {
  for (final e in entries) {
    if (e.op == 'invite' && e.b['ipk'] == invitePk && entryShortHash(await e.hash()) == entryHash) return e;
  }
  return null;
}

/// SHA-256 as b64url (for checking signed files).
Future<String> sha256B64(List<int> bytes) async => b64urlEncode(await _sha(bytes));
