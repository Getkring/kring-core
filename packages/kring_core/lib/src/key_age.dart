// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// A circle key does not live for ever: once it is [keyMaxAge] old, a member replaces it, so a key that leaked on its
// own (a link from an earlier app, a backup of one device's key store) stops opening anything new, and a quiet circle
// no longer stays on one key for years. The app rotates by this rule. A browser and a watch make no
// circle keys, so they have no counterpart of it.
import 'invite_rules.dart';
import 'roster_policy.dart' show olderAppsConfirmDue;
import 'roster.dart';

/// The oldest a circle key may get before a member replaces it.
const keyMaxAge = Duration(days: 30);

/// Members take their turn this far apart, so not every phone makes a key at the same moment (the server accepts one).
const keyAgeStep = Duration(hours: 1);

/// When the roster says the current circle key was made (ms since 1970): the time of the `keys` entry of the current
/// epoch, or of the circle's first entry when the key was never replaced. 0: unknown.
int keyBorn(RosterState st) {
  if (st.entries.isEmpty) return 0;
  final n = st.keyEntries[st.epoch]?.n ?? 0;
  final t = n >= 0 && n < st.entries.length ? st.entries[n].b['t'] : null;
  return t is int ? t : 0;
}

/// Must [me] replace the circle key because it is older than [keyMaxAge]?
/// - Only a verified member that is no watch and no web dashboard.
/// - In turns: the members in order of device id, starting one further at every epoch, each [keyAgeStep] after the
///   one before (at most a day), so a phone that is switched off delays it by an hour, not for good.
/// - While an invite is open this waits, at most [inviteMaxAge] (no invite lives longer). A new key ends an invite that
///   carries the key; a keyless one stays open, but an app from before keyless invites holds a join after a new key
///   suspect until a member confirms it ([olderAppsConfirmDue]), so this waits for those too rather than cause that.
/// - The clock is this device's. A key dated in the future (a phone with a wrong clock made it) is not replaced early:
///   that would make two phones with different clocks rotate in turns without end.
/// - [serverEpoch]: the epoch the server holds keys for. Above the roster's, a newer key usually exists whose `keys` entry
///   is still on its way: the age of the key it replaced says nothing, so this waits. Not for ever: a roster that lags
///   the server for good (an entry that never came) waits at most [inviteMaxAge] longer, as for an open invite.
bool keyAgeDue(RosterState st, String me, {required int now, int? serverEpoch}) {
  if (st.anchorMissing) return false;
  bool makes(RosterMember m) => m.verified && !m.isWatch && m.role != 'viewer';
  final mine = st.members[me];
  if (mine == null || !makes(mine)) return false;
  final born = keyBorn(st);
  if (born <= 0 || born > now) return false;
  final over = now - born - keyMaxAge.inMilliseconds;
  if (over < 0) return false;
  if (over < inviteMaxAge.inMilliseconds && invitesOf(st).any((i) => i.open(now))) return false;
  // a circle's first key is epoch 1 without a `keys` entry (the roster then says 0)
  if (over < inviteMaxAge.inMilliseconds && serverEpoch != null && serverEpoch > (st.epoch < 1 ? 1 : st.epoch)) return false;
  final order = [for (final m in st.members.values) if (makes(m)) m.device]..sort();
  final rank = (order.indexOf(me) - st.epoch) % order.length;
  return over >= (rank > 24 ? 24 : rank) * keyAgeStep.inMilliseconds;
}
