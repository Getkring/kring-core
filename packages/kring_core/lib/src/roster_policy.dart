// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Local policy on top of the roster rules: entries the rules accept (every app version reads the same roster, so
// rejecting them would split a circle with older apps) but that no honest app ever writes. web/js/roster.js has the
// same function (rosterPolicy), checked against Dart's verdicts in web/test/roster-policy-vector.test.js.
//
// A suspect entry stays in the roster with its effect on membership, exactly as before. What changes is what an
// honest app does with it:
// - it alarms (visible to the user);
// - a suspect device never gets a circle key from this app (rotations, older keys, per-friend sealing) and its key
//   boxes are never accepted, nor any box of a circle key a suspect entry introduced;
// - a removal of someone else written by a suspect device, or by a member without the authority for it, does not make the
//   removed member forget the circle.
// A member that vouches (not suspect, not a web dashboard, not a watch, not a phone that is still unconfirmed after
// joining via the number) clears a suspect device with a `confirm` (its QR code scanned).
// What an unconfirmed phone brought in rests on the number alone. Once someone else removes that phone within its
// first day (the owner's "this wasn't me", or a removal as a suspected SIM swap), everything it brought in is suspect too, as
// the server takes it all along with such a veto.
import 'dart:math';

import 'invite_rules.dart';
import 'phone_join.dart' show phoneJoinProof;
import 'roster.dart';

/// Why an entry is suspect ([SuspectAct.reason]).
abstract final class SuspectReason {
  /// Written by a web dashboard (role `viewer`), other than its own departure. A dashboard only reads.
  static const viewer = 'viewer';

  /// Written by a device whose own admission is suspect (and not cleared by a `confirm` since).
  static const suspectAuthor = 'suspect_author';

  /// A join on an invite whose inviter was removed (or left) after making it: that removal voids the invite.
  static const removedInviter = 'removed_inviter';

  /// A join on an invite that was no longer valid at that place in the chain: a newer circle key was recorded after it
  /// (the server drops every open invite that carries a circle key at a new key; a keyless invite (`kl`) stays open
  /// there, so a new key does not void it here either), a member was removed by someone else after it (the server drops
  /// every open invite then too, so a removed person cannot come back on another member's link), or the chain had already
  /// passed its deadline (its expiry, at most [inviteMaxAge] after it was made, plus a day of clock tolerance). Apps
  /// before keyless invites also void a keyless invite at a new key ([rosterPolicy] with `asOlderApps`); a member
  /// clears such a join for them with a `confirm` ([olderAppsConfirmDue]).
  static const staleInvite = 'stale_invite';

  /// A device that someone else removed joins again on an invite. Only a member adding it directly (a
  /// deliberate decision, e.g. letting it back in) or an administrator's invite made after that removal (as the
  /// server allows it) readmits it cleanly.
  static const removedMember = 'removed_member';

  /// A join on an invite made by a web dashboard or a suspect device.
  static const suspectInviter = 'suspect_inviter';

  /// A removal of someone else by a member without the authority for it: a child removing anyone, or a member
  /// that is no administrator removing an administrator. The roster rules let any verified member remove another (older apps
  /// read the same chain, so that stays), but the server refuses such a removal and no honest app writes it. Exempt, as on the
  /// server: the author's own devices (tied by `for`), devices it added itself (its watches, the web dashboards it paired),
  /// and someone's new phone admitted via the number that nobody confirmed yet. The administrators are those the roster made:
  /// the creator, devices an administrator added as administrator, and an administrator's own new device (tied by `for`) once
  /// confirmed. Roles given on the server only (a promotion, the last administrator's successor) are not in the roster, so
  /// such a member is judged as a member here; removing a plain member is never flagged for that reason.
  static const noAuthority = 'no_authority';

  /// Brought in (an `add` it signed, a join on its invite, or further down such a chain) by a phone admitted via the
  /// number that someone else removed while it was unconfirmed and within its first day ([phoneJoinProof], by the times the
  /// entries claim): a veto or a removal as a suspected SIM swap. Re-adding it directly, or a `confirm`, by a member that vouches
  /// clears it.
  static const removedUnproven = 'removed_unproven';

  static const all = {viewer, suspectAuthor, removedInviter, staleInvite, suspectInviter, removedMember, noAuthority, removedUnproven};
}

/// One suspect entry. [n]: entry number; [dev]: the device it admits, removes, confirms or links; [epoch]: for `keys`.
typedef SuspectAct = ({int n, String op, String by, String? dev, int? epoch, String reason});

/// Outcome of [rosterPolicy].
class RosterPolicy {
  RosterPolicy(this.acts, this.suspect, [this.phoneUnconfirmed = const {}]);

  /// Every suspect entry, in roster order: suspect admissions (`add`) and changes by suspect devices or dashboards.
  final List<SuspectAct> acts;

  /// Devices whose latest admission is suspect and not cleared, current members and former ones alike, with the reason
  /// of that admission.
  final Map<String, String> suspect;

  /// Devices that, at the end of the chain, rest on a phone admitted via the number that no member that vouches has
  /// confirmed (a day without objection proves such a phone for older keys, not for vouching): their `confirm` clears
  /// nobody, and a `confirm` of them would prove them. The same set that decides who vouches above.
  final Set<String> phoneUnconfirmed;

  /// Whether [device]'s admission is suspect.
  bool isSuspect(String device) => suspect.containsKey(device);

  /// Current members of [st] that are suspect.
  Set<String> members(RosterState st) => {for (final d in st.members.keys) if (suspect.containsKey(d)) d};

  /// Whether the `keys` entry for [epoch] in [st] is a suspect act.
  bool suspectEpoch(RosterState st, int epoch) {
    final k = st.keyEntries[epoch];
    return k != null && acts.any((a) => a.n == k.n && a.op == 'keys');
  }
}

/// Clock tolerance for an invite's deadline, as in the roster rule for invite expiry.
const _skewMs = 24 * 3600 * 1000;

int _t(RosterEntry e) => e.b['t'] is int ? e.b['t'] as int : 0;

/// A role a device may claim for itself, as in verifyRoster (roster.dart): anything else is a plain member.
String _safeRole(Object? r) => r == 'member' || r == 'child' ? r as String : 'member';

/// Judges every entry of a verified roster at its place in the chain (see the top of this file). Pure and without a
/// clock: the same roster gives the same verdict on every device, in Dart and in the browser.
/// [asOlderApps]: judge as the apps from before keyless invites do (0.42.x and earlier), for which a newer circle key
/// voids a keyless invite too. Only to see what an older app in the circle makes of a join ([olderAppsConfirmDue]).
RosterPolicy rosterPolicy(RosterState st, {bool asOlderApps = false}) {
  final acts = <SuspectAct>[];
  final suspect = <String, String>{};
  final viewer = <String>{}, watch = <String>{}, phoneUnconfirmed = <String>{};
  final adder = <String, String>{};
  final removedAt = <String, int>{};
  // devices removed by someone else (by a device trusted at that point and allowed to), with the entry number, until a member
  // adds them back directly
  final removedByOther = <String, int>{};
  final invites = <String, ({int n, String by, bool bad, bool admin})>{};
  // The role the roster gave each device (as verifyRoster does), the own devices an add ties it to (`for`), and the
  // devices that carry an administrator's authority as its own new device
  final role = <String, String>{};
  final ownOf = <String, Set<String>>{};
  final inherits = <String>{};
  final ignored = {for (final r in st.ignored) r.n};
  // entries by a device that was trusted when it wrote them: only those bound an invite's deadline (a suspect device
  // cannot make an honest join look late)
  final trustedEntry = <bool>[];
  // Per unconfirmed phone the claimed time its number chain began, and the devices it brought in while unconfirmed
  final phoneAt = <String, int>{};
  final brought = <String, Set<String>>{};

  bool untrusted(String d) => viewer.contains(d) || suspect.containsKey(d);
  bool vouches(String d) => !untrusted(d) && !watch.contains(d) && !phoneUnconfirmed.contains(d);
  bool admin(String d) => role[d] == 'admin' || (inherits.contains(d) && !phoneUnconfirmed.contains(d));
  bool own(String a, String b) => (ownOf[a]?.contains(b) ?? false) || (ownOf[b]?.contains(a) ?? false);
  bool mayRemove(String by, String dev) =>
      admin(by) || adder[dev] == by || own(by, dev) || (phoneUnconfirmed.contains(dev) && role[by] != 'child') || !(role[by] == 'child' || admin(dev));
  void act(int i, RosterEntry e, String reason, {String? dev, int? epoch}) =>
      acts.add((n: i, op: e.op, by: e.by, dev: dev, epoch: epoch, reason: reason));

  String? stale(String ipk, int j) {
    final inv = invites[ipk]!;
    final info = st.invites[ipk];
    final created = _t(st.entries[inv.n]);
    final cap = created + inviteMaxAge.inMilliseconds;
    final exp = info?.exp ?? 0;
    final deadline = exp > 0 ? min(exp, cap) : cap;
    var latest = _t(st.entries[j]);
    // the server keeps a keyless invite open at a new key: a later join on it is as valid as the first
    final keysVoid = asOlderApps || st.entries[inv.n].b['kl'] != 1;
    for (var k = inv.n + 1; k < j; k++) {
      if (!trustedEntry[k]) continue;
      final e = st.entries[k];
      if ((e.op == 'keys' && keysVoid) || (e.op == 'remove' && e.b['dev'] != e.by && !ignored.contains(k))) return SuspectReason.staleInvite;
      latest = max(latest, _t(st.entries[k]));
    }
    return latest > deadline + _skewMs ? SuspectReason.staleInvite : null;
  }

  void admit(String dev, {required String by, String? reason, bool isViewer = false, bool isWatch = false, bool viaPhone = false, int? at}) {
    adder[dev] = by;
    phoneAt.remove(dev);
    if (viaPhone && at != null) phoneAt[dev] = at;
    if (dev != by && phoneUnconfirmed.contains(by)) (brought[by] ??= {}).add(dev);
    if (reason != null) {
      suspect[dev] = reason;
    } else {
      suspect.remove(dev);
    }
    isViewer ? viewer.add(dev) : viewer.remove(dev);
    isWatch ? watch.add(dev) : watch.remove(dev);
    viaPhone ? phoneUnconfirmed.add(dev) : phoneUnconfirmed.remove(dev);
  }

  // Every device [phone] brought in that is still there on that admission becomes suspect, down the chain.
  void taint(String phone) {
    final todo = [phone];
    final seen = <String>{phone};
    while (todo.isNotEmpty) {
      final p = todo.removeLast();
      for (final d in brought.remove(p) ?? const <String>{}) {
        // only while that admission stands: re-added or confirmed by a member that vouches, it no longer rests on [p]
        if (!seen.add(d) || adder[d] != p || suspect.containsKey(d) || !phoneUnconfirmed.contains(d)) continue;
        suspect[d] = SuspectReason.removedUnproven;
        todo.add(d);
      }
    }
  }

  for (var i = 0; i < st.entries.length; i++) {
    final e = st.entries[i];
    final by = e.by;
    final dev = e.b['dev'] is String ? e.b['dev'] as String : null;
    trustedEntry.add(!untrusted(by));
    if (ignored.contains(i)) continue;
    final authorReason = viewer.contains(by) ? SuspectReason.viewer : SuspectReason.suspectAuthor;
    switch (e.op) {
      case 'create':
      case 'enroll':
        admit(dev!, by: by);
        role[dev] = e.op == 'create' ? 'admin' : _safeRole(e.b['role']);
        ownOf.remove(dev);
        inherits.remove(dev);
      case 'invite':
        final ipk = e.b['ipk'] as String;
        invites[ipk] = (n: i, by: by, bad: untrusted(by), admin: admin(by));
        if (untrusted(by)) act(i, e, authorReason);
      case 'add':
        final ipk = e.b['inv'];
        if (ipk is String) {
          final inv = invites[ipk]!;
          final out = removedByOther[dev];
          final reason = inv.bad
              ? SuspectReason.suspectInviter
              : (removedAt[inv.by] ?? -1) > inv.n
                  ? SuspectReason.removedInviter
                  : stale(ipk, i) ?? (out != null && !(inv.admin && inv.n > out) ? SuspectReason.removedMember : null);
          role[dev!] = st.invites[ipk]?.role ?? _safeRole(e.b['role']);
          ownOf.remove(dev);
          inherits.remove(dev);
          // joining on an invite of an unconfirmed phone keeps that phone's standing (as for the phone rule)
          admit(dev, by: inv.by, reason: reason, viaPhone: phoneUnconfirmed.contains(inv.by), at: phoneAt[inv.by]);
          if (reason != null) act(i, e, reason, dev: dev);
        } else {
          final reason = untrusted(by) ? authorReason : null;
          if (reason == null) removedByOther.remove(dev);
          final r = e.b['role'];
          final phone = e.b['via'] == 'phone';
          // as verifyRoster: via the number at most member or child; only an administrator makes an administrator
          final given = phone ? _safeRole(r) : (r is String ? r : 'member');
          role[dev!] = given == 'admin' && role[by] != 'admin' ? 'member' : given;
          final f = e.b['for'];
          final mine = {if (f is List) ...f.whereType<String>()};
          // an administrator's own new device: admitted by that device itself, or via the number for it (then only once confirmed)
          final heir = (mine.contains(by) && admin(by)) || (phone && mine.any(admin));
          ownOf[dev] = mine;
          heir ? inherits.add(dev) : inherits.remove(dev);
          admit(dev,
              by: by,
              reason: reason,
              isViewer: !phone && r == 'viewer',
              isWatch: !phone && r == watchRole,
              viaPhone: phone || phoneUnconfirmed.contains(by),
              at: phone ? _t(e) : phoneAt[by]);
          if (reason != null) act(i, e, reason, dev: dev);
        }
      case 'confirm':
        if (dev == by) break;
        if (untrusted(by)) {
          act(i, e, authorReason, dev: dev);
        } else if (vouches(by)) {
          suspect.remove(dev);
          phoneUnconfirmed.remove(dev);
        }
      case 'link':
        if (untrusted(by)) act(i, e, authorReason, dev: dev);
      case 'remove':
        removedAt[dev!] = i;
        if (dev == by) break;
        if (untrusted(by)) {
          if (adder[dev] != by) act(i, e, authorReason, dev: dev);
        } else if (!mayRemove(by, dev)) {
          act(i, e, SuspectReason.noAuthority, dev: dev);
        } else {
          removedByOther[dev] = i;
          final at = phoneAt[dev];
          if (phoneUnconfirmed.contains(dev) && at != null && _t(e) - at < phoneJoinProof.inMilliseconds) taint(dev);
        }
      case 'keys':
        if (untrusted(by)) act(i, e, authorReason, epoch: e.b['e'] as int);
    }
    // a suspect entry never moves an invite's deadline either
    if (acts.isNotEmpty && acts.last.n == i) trustedEntry[i] = false;
  }
  return RosterPolicy(acts, suspect, Set.unmodifiable(phoneUnconfirmed));
}

/// Members that an older app in the circle (from before keyless invites) holds suspect while the current rule holds them
/// clean. The two readings differ in one point only (an older app counts a newer circle key against a keyless invite
/// too), so every such verdict goes back to that: a join on a keyless link after a new key ([SuspectReason.staleInvite]),
/// and further down the chain whatever such a member brought in before it was confirmed (a join on its invite:
/// [SuspectReason.suspectInviter]; a device it added: [SuspectReason.suspectAuthor]). Such an app would alarm about them,
/// seal them no key and refuse every key they make. A `confirm` by a member that vouches clears a suspect admission in
/// every app version, so [me] writes one for each of them. Only a verified member that is no watch or web dashboard, not
/// suspect in either view and not an unconfirmed phone in either view ([RosterPolicy.phoneUnconfirmed]: so its
/// confirmation counts for older apps too; a phone once admitted via the number and confirmed since vouches like any
/// member), and only for a verified person that is no watch, no web dashboard and not an unconfirmed phone either: the
/// confirmation then changes nothing else (no phone is proven by it, no watch changes manager). Empty once confirmed.
List<String> olderAppsConfirmDue(RosterState st, String me) {
  if (st.anchorMissing) return const [];
  final mine = st.members[me];
  if (mine == null || !mine.verified || mine.isWatch || mine.role == 'viewer') return const [];
  final older = rosterPolicy(st, asOlderApps: true);
  if (older.suspect.isEmpty) return const [];
  final current = rosterPolicy(st);
  bool unconfirmed(String d) => older.phoneUnconfirmed.contains(d) || current.phoneUnconfirmed.contains(d);
  if (older.isSuspect(me) || current.isSuspect(me) || unconfirmed(me)) return const [];
  return [
    for (final d in older.suspect.keys)
      if (d != me && !current.isSuspect(d) && !unconfirmed(d))
        if (st.members[d] case final m? when m.verified && !m.isWatch && m.role != 'viewer') d,
  ];
}

/// Open invites that an honest app revokes with its next circle key: made by a device removed since, made before a removal
/// of someone else (the removed person must not come back on another member's link), or made by a web
/// dashboard or suspect device; not revoked, not used up, and one the roster lets [me] revoke (its own, or any as an admin;
/// anything else would be ignored). Older apps honour such a revocation too, so such an invite stops admitting anyone in
/// every app version that knows revocations.
List<String> invitesToRevoke(RosterState st, String me, {RosterPolicy? policy}) {
  final mine = st.members[me];
  if (mine == null || !mine.verified || mine.isWatch || st.anchorMissing) return const [];
  final p = policy ?? rosterPolicy(st);
  final removedAfter = <String, int>{};
  var lastOtherRemoval = -1;
  final suspectN = {for (final a in p.acts) a.n};
  for (var i = 0; i < st.entries.length; i++) {
    final e = st.entries[i];
    if (e.op != 'remove' || e.b['dev'] is! String || st.ignored.any((r) => r.n == i)) continue;
    removedAfter[e.b['dev'] as String] = i;
    if (e.b['dev'] != e.by && !suspectN.contains(i)) lastOtherRemoval = i;
  }
  final bad = {for (final a in p.acts) if (a.op == 'invite') a.n};
  return [
    for (final MapEntry(key: ipk, value: inv) in st.invites.entries)
      if (!st.revokedInvites.contains(ipk) &&
          inv.used < inv.uses &&
          (inv.by == me || mine.role == 'admin') &&
          ((removedAfter[inv.by] ?? -1) > inv.n || lastOtherRemoval > inv.n || bad.contains(inv.n)))
        ipk,
  ];
}

/// Whether [member] held the circle key of [epoch], judged by the roster alone: named in that epoch's `keys` entry; or
/// the key current at its admission; or, without a `keys` entry for that epoch, any epoch from its admission (from the
/// start for the creator and for members carried over from before the roster) up to its removal. Used to pass older
/// keys only to a member's own new device, and only keys that member had.
bool memberHeldEpoch(RosterState st, String member, int epoch) {
  final m = st.ever[member];
  if (m == null || m.n < 0 || m.n >= st.entries.length) return false;
  final k = st.keyEntries[epoch];
  final first = st.entries[m.n].op;
  final lo = first == 'create' || first == 'enroll' ? 0 : st.epochAt[m.n];
  if (epoch == lo && first != 'create' && first != 'enroll') return true;
  if (k != null && k.n > m.n) return k.to.contains(member);
  final hi = st.members.containsKey(member) ? null : st.removedEpoch[member];
  return epoch >= lo && (hi == null || epoch <= hi);
}
