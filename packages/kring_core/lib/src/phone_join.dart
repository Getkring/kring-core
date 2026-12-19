// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
import 'roster.dart';

// Safety net against number takeover (SIM swap, reissued number, compromised server). A new phone joining via the
// number (`add` with 'via': 'phone') joins immediately but gets older circle keys only once proven:
// - a day in the circle without being removed, or
// - a `confirm` by a member that vouches: one that did not join via the number itself, or that was already confirmed
//   by such a member when it confirmed (a chain back to a member outside the number). A phone cannot confirm itself,
//   and two phones from a taken-over number cannot confirm each other. Waiting out the day proves a phone, but
//   does not make its confirmations count.
// A device such a phone brings in itself (an `add` it signs, a join on its own invite: second phone, watch, web
// dashboard) is just as unproven, on the same clock, and does not vouch either, until the chain runs through a member
// that vouches: a confirm of that device or of the phone that brought it in. If that phone is removed before
// it is proven, its devices are never proven by time.
// Nothing an unproven device writes itself proves anything:
// - a join on its own invite leaves it as unproven as it was;
// - a phone it admits "via the number" waits at least as long as it does, and only while it stays (the time in that
//   entry is its own claim);
// - once removed, it is proven only by a confirm, or by coming back through a member that vouches; coming back on its
//   own invite or through a device that is itself unproven never restarts or continues the day.
// This lives in the signed roster, so the server cannot speed it up. The circle shows such a phone for a week.

/// How long a phone that joined via the number waits for the old history.
const phoneJoinProof = Duration(hours: 24);

/// How long the circle highlights a new phone.
const phoneJoinVisible = Duration(days: 7);

/// A new phone in the roster.
class PhoneJoin {
  PhoneJoin({required this.device, required this.at, required this.by, required this.confirmed, this.through, this.needsConfirm = false});
  final String device;

  /// When the phone joined via the number; for a device it brought in, that phone's time (one clock per takeover).
  final DateTime at;

  /// The member that admitted it (often automatic); for an invite join, the inviter.
  final String by;

  /// A member that vouches sent a `confirm` after the `add` (see [phoneJoinOf]).
  final bool confirmed;

  /// null: joined via the number itself; else the phone via the number that brought this device in.
  final String? through;

  /// The day no longer proves it, only a `confirm` does: it was removed unproven and came back without a member that
  /// vouches, or the unproven phone it depends on left or is in that state itself.
  final bool needsConfirm;
}

/// The latest admission of [device] via the phone number, or through a device admitted that way and not yet proven;
/// null if it joined another way (invite, QR, founder) from a member that vouches.
PhoneJoin? phoneJoinOf(RosterState st, String device) => _phoneJoins(st)[device];

/// A change for others that a device made while the roster did not prove it yet: a removal of someone else (not
/// a device it brought in itself), a circle key or an invite. The roster keeps such an entry (old apps apply it, so
/// ignoring it would split the circle); apps alarm about it and accept no circle key from it. [n]: entry number.
typedef UnprovenAct = ({int n, String by, String op, String? dev, int? epoch});

/// Every [UnprovenAct] in the roster, judged at the entry's place in the chain: confirmed before it, or a day since the
/// admission by then. The time is the author's own claim, so never later than [now]: a phone cannot look proven by
/// dating its entry a day ahead.
List<UnprovenAct> unprovenActs(RosterState st, {DateTime? now}) {
  final t = now ?? DateTime.now();
  final out = <UnprovenAct>[];
  for (var i = 0; i < st.entries.length; i++) {
    final e = st.entries[i];
    if (e.op != 'remove' && e.op != 'keys' && e.op != 'invite') continue;
    final dev = e.b['dev'];
    if (e.op == 'remove' && (dev is! String || dev == e.by || st.ever[dev]?.addedBy == e.by)) continue;
    final j = _phoneJoins(st, until: i)[e.by];
    if (j == null || j.confirmed) continue;
    final claimed = e.b['t'];
    final at = DateTime.fromMillisecondsSinceEpoch(claimed is int ? claimed : 0);
    if (!j.needsConfirm && (at.isAfter(t) ? t : at).difference(j.at) >= phoneJoinProof) continue;
    final ep = e.b['e'];
    out.add((n: i, by: e.by, op: e.op, dev: dev is String ? dev : null, epoch: e.op == 'keys' && ep is int ? ep : null));
  }
  return out;
}

/// One admission while the roster is read. [root]: the unproven phone whose standing the day depends on (for a device
/// it brought in, [through]; for a phone it admitted via the number, that phone). [lapsed]: see [PhoneJoin.needsConfirm].
typedef _Join = ({String device, DateTime at, String by, String? through, String? root, bool lapsed});

/// Latest phone admission per device, in roster order. A `confirm` counts only if its author vouches at that point
/// in the chain: not a watch, not the device itself, and not an unconfirmed phone admitted via the number or a device
/// such a phone brought in.
Map<String, PhoneJoin> _phoneJoins(RosterState st, {int? until}) {
  final last = <String, _Join>{};
  final confirmed = <String>{};
  final inviter = <String, String>{};
  bool unproven(String d) => last.containsKey(d) && !confirmed.contains(d);
  bool vouches(String d) => !(st.ever[d]?.isWatch ?? false) && !unproven(d);
  DateTime later(DateTime a, DateTime b) => a.isAfter(b) ? a : b;
  for (final e in until == null ? st.entries : st.entries.take(until)) {
    if (e.op == 'invite') {
      final ipk = e.b['ipk'];
      if (ipk is String) inviter[ipk] = e.by;
      continue;
    }
    final dev = e.b['dev'];
    if (dev is! String) continue;
    if (e.op == 'add') {
      final t = e.b['t'], ipk = e.b['inv'];
      final adder = ipk is String ? inviter[ipk] : e.by;
      final viaPhone = e.b['via'] == 'phone' && t is int;
      // An `add` of a device that still has an unproven admission: it was removed in between, unproven.
      final was = unproven(dev) ? last[dev] : null;
      confirmed.remove(dev);
      if (adder == dev) {
        // on its own invite: that proves nothing, and the day it had is gone
        if (was != null) {
          last[dev] = (device: dev, at: t is int ? later(was.at, DateTime.fromMillisecondsSinceEpoch(t)) : was.at, by: was.by, through: was.through, root: was.root, lapsed: true);
        } else {
          last.remove(dev);
        }
      } else if (adder != null && unproven(adder)) {
        // Through an unproven device. If this device was itself removed unproven, or the chain leads back to it (it
        // cannot be its own proof), the day is gone.
        final from = last[adder]!;
        if (viaPhone) {
          // admitted via the number by an unproven device: its own admission (only its own confirm proves it), but
          // never earlier than that device's, whatever time the entry claims
          final root = from.root ?? adder;
          last[dev] = (device: dev, at: later(from.at, DateTime.fromMillisecondsSinceEpoch(t)), by: e.by, through: null, root: root, lapsed: was != null || root == dev);
        } else {
          // brought in by an unproven phone (its own add or invite): unproven on that phone's clock
          final through = from.through ?? adder;
          last[dev] = (device: dev, at: from.at, by: adder, through: through, root: through, lapsed: was != null || through == dev);
        }
      } else if (viaPhone) {
        last[dev] = (device: dev, at: DateTime.fromMillisecondsSinceEpoch(t), by: e.by, through: null, root: null, lapsed: false);
      } else {
        last.remove(dev);
      }
    } else if (e.op == 'confirm' && last.containsKey(dev) && e.by != dev && vouches(e.by)) {
      confirmed.add(dev);
      // the chain to the devices this phone brought in now runs through a member that vouches
      for (final j in last.values) {
        if (j.through == dev) confirmed.add(j.device);
      }
    }
  }
  // The day counts only while every phone it depends on is still there and has not lost its own day; the clock is
  // never earlier than theirs (such a phone may have been admitted anew).
  bool waits(_Join j, [int depth = 0]) {
    if (j.lapsed) return true;
    final root = j.root;
    if (root == null) return false;
    if (!st.members.containsKey(root) || depth > last.length) return true;
    return unproven(root) && waits(last[root]!, depth + 1);
  }

  DateTime clock(_Join j, [int depth = 0]) {
    final root = j.root;
    return root != null && unproven(root) && depth <= last.length ? later(j.at, clock(last[root]!, depth + 1)) : j.at;
  }

  return {
    for (final j in last.values)
      j.device: PhoneJoin(device: j.device, at: clock(j), by: j.by, confirmed: confirmed.contains(j.device), through: j.through, needsConfirm: waits(j)),
  };
}

/// Whether a key box for [epoch] signed by [by] comes from an unproven device: the epoch's `keys` entry is an
/// [UnprovenAct], or [by] is not proven now. Apps accept no such box; the roster itself stays as every app reads it.
bool keyBoxFromUnproven(RosterState st, int epoch, String? by, {DateTime? now}) {
  if (by != null && !rosterProven(st, by, now: now)) return true;
  final k = st.keyEntries[epoch];
  return k != null && unprovenActs(st, now: now).any((a) => a.n == k.n);
}

/// Whether [device] may receive older circle keys: confirmed, or a day in the circle while the day still counts
/// ([PhoneJoin.needsConfirm]).
bool rosterProven(RosterState st, String device, {DateTime? now}) {
  final j = phoneJoinOf(st, device);
  if (j == null || j.confirmed) return true;
  if (j.needsConfirm) return false;
  return (now ?? DateTime.now()).difference(j.at) >= phoneJoinProof;
}

/// Unconfirmed phones admitted via the number in the last week, and the devices they brought in, newest first.
List<PhoneJoin> recentPhoneJoins(RosterState st, {DateTime? now}) {
  final t = now ?? DateTime.now();
  final joins = _phoneJoins(st);
  return [
    for (final d in st.members.keys)
      if (joins[d] case final j? when !j.confirmed && t.difference(j.at) < phoneJoinVisible && !st.members[d]!.isWatch) j,
  ]..sort((a, b) => b.at.compareTo(a.at));
}
