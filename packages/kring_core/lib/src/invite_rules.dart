// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// What the roster says about each invite, and when the circle key must be replaced because of one. A current invite
// link holds no circle key (`kl` in its entry, invite.dart): a member seals the current key to the joiner after its
// signed `add` ([handoverDue]), and no key has to be replaced for it. A link from an older app holds the key. The app rotates
// by this rule; web/js/roster.js has the same rule (inviteRotationDue), checked against
// Dart's verdicts in web/test/invite-vector.test.js.
import 'dart:math';

import 'roster.dart';
import 'roster_policy.dart';

/// An invite link is usable for at most this long after its `invite` entry, whatever expiry it names.
const inviteMaxAge = Duration(hours: 72);

/// Members other than the inviter (and the last joiner) wait this long before they rotate, so not everyone rotates at
/// once; the server accepts only one new epoch anyway.
const inviteRotationGrace = Duration(hours: 1);

/// One invite as the roster records it.
class InviteInfo {
  InviteInfo({required this.ipk, required this.by, required this.uses, required this.n, required this.created, required this.deadline,
      required this.revoked, required this.joined, required this.keyedAfter, this.keyless = false});

  /// The invite's public key (`ipk`).
  final String ipk;

  /// Who created it.
  final String by;
  final int uses;

  /// Entry number of the `invite` entry.
  final int n;

  /// Time of the `invite` entry (ms since 1970).
  final int created;

  /// Until when it admits anyone: its expiry, at most [inviteMaxAge] after [created].
  final int deadline;

  /// Revoked in a `keys` entry.
  final bool revoked;

  /// Devices that joined with it, in order, with the time of their `add` entry.
  final List<({String device, int t})> joined;

  /// A newer circle key was recorded after it: its link no longer carries the current key.
  final bool keyedAfter;

  /// Its link holds no circle key (`kl: 1` in the `invite` entry): nothing leaked with the link, so no key is replaced
  /// for it.
  final bool keyless;

  bool get full => joined.length >= uses;

  /// Still admits someone at [now].
  bool open(int now) => !revoked && !full && now <= deadline;
}

int _int(Object? v) => v is int ? v : 0;

/// Every invite in the roster, oldest first.
List<InviteInfo> invitesOf(RosterState st) {
  final lastKeys = st.keyEntries.values.fold(-1, (a, k) => max(a, k.n));
  final joins = <String, List<({String device, int t})>>{};
  for (final e in st.entries) {
    final ipk = e.b['inv'];
    if (e.op == 'add' && ipk is String && st.invites.containsKey(ipk)) (joins[ipk] ??= []).add((device: e.b['dev'] as String, t: _int(e.b['t'])));
  }
  final out = <InviteInfo>[];
  for (final MapEntry(key: ipk, value: i) in st.invites.entries) {
    final created = i.n >= 0 && i.n < st.entries.length ? _int(st.entries[i.n].b['t']) : 0;
    final cap = created + inviteMaxAge.inMilliseconds;
    out.add(InviteInfo(
      ipk: ipk,
      by: i.by,
      uses: i.uses,
      n: i.n,
      created: created,
      deadline: i.exp > 0 ? min(i.exp, cap) : cap,
      revoked: st.revokedInvites.contains(ipk),
      joined: joins[ipk] ?? const [],
      keyedAfter: lastKeys > i.n,
      keyless: i.n >= 0 && i.n < st.entries.length && st.entries[i.n].b['kl'] == 1,
    ));
  }
  out.sort((a, b) => a.n.compareTo(b.n));
  return out;
}

/// Only for an invite whose link holds the circle key (made by an older app; a keyless invite never asks for a new
/// key). Such a link carries the circle key of its epoch. An invite admits up to
/// its `uses` people, so the key cannot change after every join (that would break the link for the next person).
/// Instead it is replaced as soon as an invite made under the current key is spent:
/// - the last place used: by the inviter or that last joiner at once, by any other verified member after
///   [inviteRotationGrace];
/// - expired, at the latest [inviteMaxAge] after it was made: by the inviter at once, by others after the grace;
/// - revoked: the revoking `keys` entry is itself the new key.
/// A rotation voids every open invite with a key on the server (a keyless one stays open). [me] must be a verified, non-watch member. Pure, also in web/js.
bool inviteRotationDue(RosterState st, String me, {required int now}) {
  if (st.anchorMissing) return false;
  final mine = st.members[me];
  if (mine == null || !mine.verified || mine.isWatch) return false;
  final grace = inviteRotationGrace.inMilliseconds;
  for (final i in invitesOf(st)) {
    if (i.keyedAfter || i.revoked || i.keyless) continue;
    int at;
    if (i.full) {
      // an invite without places (uses 0) is spent from the start
      final last = i.uses > 0 ? i.joined[i.uses - 1] : null;
      if (i.by == me || last?.device == me) return true;
      at = last?.t ?? i.created;
    } else if (now > i.deadline) {
      if (i.by == me) return true;
      at = i.deadline;
    } else {
      continue;
    }
    // a time in the future does not postpone it
    if (at > now || now - at > grace) return true;
  }
  return false;
}

/// How long a device that joined on a keyless invite waits for a member to seal the current circle key to it, before
/// it makes the circle's next key itself. Its own key works without anyone, but costs more: it reads each member only
/// after that member's phone has fetched it, and an invite that carries the key ends at it (a keyless one stays open).
const handoverWait = Duration(minutes: 5);

/// Whether a device that joined on a keyless invite may make the circle's next key itself once [handoverWait] is over.
/// Not while an app from before keyless invites would hold its join suspect (a newer key came between the invite and the
/// join, [rosterPolicy] `asOlderApps`): such an app refuses every key that device makes, so its users could no longer
/// read the circle. It then waits for a member: one that hands it the current key ([handoverDue]) also confirms the
/// join for older apps ([olderAppsConfirmDue]), after which this holds again. Nobody loses anything by the wait; the
/// newcomer reads nothing until a member's phone answers, as before it held a key.
bool ownKeyAllowed(RosterState st, String me) => st.members.containsKey(me) && !rosterPolicy(st, asOlderApps: true).isSuspect(me);

/// Members that joined on a keyless invite after the newest circle key was recorded: they cannot hold it, and nothing
/// in their link gives it. A member that holds the key seals it to each of them (the roster, never the server, says
/// who). Only clean joins: verified, not a watch or web dashboard. The caller leaves out whoever its policy holds
/// suspect or unproven (roster_policy.dart, phone_join.dart).
List<String> handoverDue(RosterState st) {
  if (st.anchorMissing) return const [];
  final keyed = st.keyEntries[st.epoch]?.n ?? -1;
  final keyless = {for (final i in invitesOf(st)) if (i.keyless) i.ipk};
  return [
    for (final m in st.members.values)
      if (m.verified && !m.isWatch && m.role != 'viewer' && m.n > keyed && m.n < st.entries.length)
        if (st.entries[m.n] case final e when e.op == 'add' && keyless.contains(e.b['inv'])) m.device,
  ];
}
