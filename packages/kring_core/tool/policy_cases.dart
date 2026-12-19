// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Local roster policy cases for the shared vector (tool/vector.dart → web/test/core-vector.json): Dart's verdict of
// rosterPolicy() and keyBoxTrusted() next to each roster, and web/test/roster-policy-vector.test.js checks that
// web/js/roster.js decides exactly the same. Deterministic keys and times, so the output only changes with the rules.
import 'package:kring_core/kring_core.dart';

const _circle = '01a1c220-0000-7000-8000-0000000000c2';
const _t0 = 1765800000000;
const _h = 3600000;

class _Dev {
  _Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final String box;
  Map<String, Object?> get keys => {'dev': id, 'box': box, 'sig': sign.pk};
}

Future<_Dev> _dev(int n) async =>
    _Dev('01a1c511-0000-7000-8000-${n.toRadixString(16).padLeft(12, '0')}', await SignKeyPair.fromSeed(List.filled(32, n)), b64urlEncode(List.filled(32, (n + 100) & 0xff)));

class _Book {
  final log = <RosterEntry>[];
  RosterState? _st;
  Future<RosterState> get st async => _st ??= await verifyRoster(_circle, log);

  Future<void> put(String op, _Dev by, Map<String, Object?> f, {int hours = 0, SignKeyPair? self, SignKeyPair? invite}) async {
    log.add(await rosterEntry(await st, op, by.id, f, signer: by.sign, self: self, invite: invite, now: DateTime.fromMillisecondsSinceEpoch(_t0 + hours * _h)));
    _st = null;
  }

  Future<void> join(_Dev d, SignKeyPair ik, {int hours = 0}) =>
      put('add', d, {...d.keys, 'role': 'member', 'inv': ik.pk}, hours: hours, self: d.sign, invite: ik);
}

Map<String, Object?> _invite(SignKeyPair ik, {int hours = 72, int uses = 5, String? role = 'member'}) =>
    {'ipk': ik.pk, 'uses': uses, 'exp': _t0 + hours * _h, if (role != null) 'role': role};

/// The policy verdict, in a form JS reproduces exactly.
Map<String, Object?> policySummary(RosterState st) {
  final p = rosterPolicy(st);
  return {
    'acts': [for (final a in p.acts) [a.n, a.op, a.by, a.dev, a.epoch, a.reason]],
    'suspect': {for (final d in p.suspect.keys.toList()..sort()) d: p.suspect[d]},
  };
}

Future<Map<String, Object?>> policyVector() async {
  final a = await _dev(1), b = await _dev(2), m = await _dev(3), m2 = await _dev(4), web = await _dev(5), evil = await _dev(6), x = await _dev(7);
  final ph = await _dev(8), w = await _dev(9);
  final ik = await SignKeyPair.fromSeed(List.filled(32, 40)), ik2 = await SignKeyPair.fromSeed(List.filled(32, 41));
  final cases = <String, ({_Book book, List<(_Dev, int, _Dev)> boxes})>{};

  Future<_Book> base() async {
    final bk = _Book();
    await bk.put('create', a, {...a.keys, 'role': 'admin'});
    await bk.put('add', a, {...b.keys, 'role': 'member'});
    return bk;
  }

  Future<_Book> withViewer() async {
    final bk = await base();
    await bk.put('add', a, {...web.keys, 'role': 'viewer', 'exp': _t0 + 12 * _h});
    return bk;
  }

  {
    final bk = await base();
    await bk.put('add', a, {...m.keys, 'role': 'member'});
    await bk.put('invite', m, _invite(ik));
    await bk.put('remove', a, {'dev': m.id}, hours: 1);
    await bk.put('keys', a, {'e': 1, 'to': [a.id, b.id], 'kc': 'x'}, hours: 1);
    await bk.join(m2, ik, hours: 2);
    cases['removedInviter'] = (book: bk, boxes: [(m2, 2, a), (a, 1, b)]);
  }
  {
    final bk = await base();
    await bk.put('add', a, {...m.keys, 'role': 'member'});
    await bk.put('invite', m, _invite(ik));
    await bk.put('remove', a, {'dev': m.id}, hours: 1);
    await bk.put('keys', a, {'e': 1, 'to': [a.id, b.id], 'kc': 'x', 'revoke': [ik.pk]}, hours: 1);
    await bk.join(m2, ik, hours: 2);
    cases['removedInviterRevoked'] = (book: bk, boxes: []);
  }
  {
    final bk = await base();
    await bk.put('add', a, {...m.keys, 'role': 'member'});
    await bk.put('invite', m, _invite(ik));
    await bk.put('remove', m, {'dev': m.id}, hours: 1);
    await bk.join(m2, ik, hours: 2);
    await bk.put('confirm', b, m2.keys, hours: 3);
    cases['leftInviterThenConfirmed'] = (book: bk, boxes: [(m2, 1, a)]);
  }
  {
    final bk = await base();
    await bk.put('invite', a, _invite(ik));
    await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id], 'kc': 'x'}, hours: 73);
    await bk.join(x, ik, hours: 71);
    cases['staleAfterRotation'] = (book: bk, boxes: [(x, 3, a)]);
  }
  {
    // a keyless invite (`kl`) stays open at a new key: the joins after it are clean, and a member's confirm (for older
    // apps) changes nothing; a removal of someone else still voids it
    final bk = await base();
    await bk.put('invite', a, {..._invite(ik), 'kl': 1});
    await bk.join(m, ik, hours: 1);
    await bk.put('keys', m, {'e': 2, 'to': [a.id, b.id, m.id], 'kc': 'x'}, hours: 1);
    await bk.join(x, ik, hours: 2);
    await bk.put('confirm', a, x.keys, hours: 2);
    await bk.put('remove', a, {'dev': b.id}, hours: 3);
    await bk.join(m2, ik, hours: 3);
    cases['keylessAfterRotation'] = (book: bk, boxes: [(x, 3, a), (m, 2, a)]);
  }
  {
    // a chain on keyless links after a new key: m joins after it, invites x on its own keyless link; x is clean
    final bk = await base();
    await bk.put('invite', a, {..._invite(ik), 'kl': 1});
    await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id], 'kc': 'x'}, hours: 1);
    await bk.join(m, ik, hours: 1);
    await bk.put('invite', m, {..._invite(ik2), 'kl': 1}, hours: 2);
    await bk.join(x, ik2, hours: 2);
    cases['keylessChain'] = (book: bk, boxes: [(x, 3, a)]);
  }
  {
    final bk = await base();
    await bk.put('invite', a, {'ipk': ik.pk, 'uses': 5, 'exp': 0});
    await bk.put('add', a, {...m.keys, 'role': 'member'}, hours: 97);
    await bk.join(x, ik, hours: 1);
    cases['eternalInviteBusyCircle'] = (book: bk, boxes: []);
  }
  {
    final bk = await withViewer();
    await bk.put('add', web, {...evil.keys, 'role': 'member'}, hours: 1);
    await bk.put('invite', web, {'ipk': ik.pk, 'uses': 1000, 'exp': 0}, hours: 1);
    await bk.put('remove', a, {'dev': web.id}, hours: 2);
    await bk.join(x, ik, hours: 3);
    cases['viewerMemberAndInvite'] = (book: bk, boxes: [(evil, 1, a), (web, 1, a), (x, 1, a)]);
  }
  {
    final bk = await withViewer();
    await bk.put('add', web, {...evil.keys, 'role': 'viewer'}, hours: 1);
    await bk.put('add', web, {...m.keys, 'role': 'member'}, hours: 1);
    await bk.put('remove', web, {'dev': m.id}, hours: 1);
    await bk.put('remove', web, {'dev': b.id}, hours: 1);
    await bk.put('keys', web, {'e': 2, 'to': [a.id, evil.id], 'kc': 'x'}, hours: 1);
    await bk.put('link', a, {'dev': web.id, 'of': null}, hours: 1);
    cases['viewerKeysRemovalsHiddenViewer'] = (book: bk, boxes: [(web, 2, a), (a, 2, evil), (a, 3, evil)]);
  }
  {
    final bk = await withViewer();
    await bk.put('add', a, {...ph.keys, 'role': 'member', 'via': 'phone', 'for': [b.id]}, hours: 1);
    await bk.put('add', web, {...evil.keys, 'role': 'member'}, hours: 1);
    await bk.put('confirm', web, evil.keys, hours: 1);
    await bk.put('confirm', ph, evil.keys, hours: 30);
    final mid = _Book()..log.addAll(bk.log);
    cases['confirmByViewerOrUnconfirmedPhone'] = (book: mid, boxes: [(evil, 1, a)]);
    await bk.put('confirm', a, ph.keys, hours: 31);
    await bk.put('confirm', ph, evil.keys, hours: 31);
    cases['confirmByConfirmedPhone'] = (book: bk, boxes: [(evil, 1, a)]);
  }
  {
    final bk = await withViewer();
    await bk.put('add', web, {...evil.keys, 'role': 'member'}, hours: 1);
    await bk.put('invite', a, {'ipk': ik.pk, 'uses': 5, 'exp': _t0 + 73 * _h}, hours: 1);
    await bk.put('keys', web, {'e': 5, 'to': [a.id], 'kc': 'x'}, hours: 200);
    await bk.put('add', evil, {...m.keys, 'role': 'member'}, hours: 300);
    await bk.join(x, ik, hours: 2);
    await bk.put('remove', evil, {'dev': m.id}, hours: 300);
    await bk.put('remove', evil, {'dev': evil.id}, hours: 300);
    cases['suspectCannotDelayHonestJoin'] = (book: bk, boxes: [(x, 6, a), (a, 5, x)]);
  }
  {
    final bk = await base();
    await bk.put('keys', a, {'e': 1, 'to': [a.id, b.id], 'kc': 'x'});
    await bk.put('invite', b, _invite(ik, uses: 2), hours: 1);
    await bk.join(x, ik, hours: 70);
    await bk.join(m, ik, hours: 71);
    await bk.put('invite', a, _invite(ik2, hours: 24, role: 'child'), hours: 1);
    await bk.put('add', a, {...m2.keys, 'role': 'member'}, hours: 30);
    await bk.join(evil, ik2, hours: 23);
    cases['honestInvites'] = (book: bk, boxes: [(x, 2, a), (a, 1, b)]);
  }
  {
    final bk = await withViewer();
    await bk.put('add', a, {...ph.keys, 'role': 'member', 'via': 'phone', 'for': [a.id]});
    await bk.put('add', a, {...w.keys, 'role': watchRole, 'of': a.id});
    await bk.put('confirm', w, b.keys); // a watch confirms nobody: ignored by the roster
    await bk.put('remove', web, {'dev': web.id}, hours: 1);
    await bk.put('keys', a, {'e': 1, 'to': [a.id, b.id, ph.id, w.id], 'kc': 'x'}, hours: 1);
    await bk.put('add', a, {...m.keys, 'role': 'member'}, hours: 1);
    await bk.put('invite', m, _invite(ik), hours: 1);
    await bk.join(x, ik, hours: 2);
    await bk.put('remove', a, {'dev': m.id}, hours: 3);
    cases['honestDashboardPhoneWatch'] = (book: bk, boxes: [(a, 1, ph), (w, 2, a), (web, 1, a), (x, 2, a)]);
  }
  {
    // a removed suspect device re-added by a member is clean; a device re-added by a dashboard is suspect again
    final bk = await withViewer();
    await bk.put('add', web, {...evil.keys, 'role': 'member'}, hours: 1);
    await bk.put('remove', a, {'dev': evil.id}, hours: 2);
    await bk.put('add', a, {...evil.keys, 'role': 'member'}, hours: 2);
    await bk.put('remove', a, {'dev': b.id}, hours: 2);
    await bk.put('add', web, {...b.keys, 'role': 'member'}, hours: 2);
    cases['readmission'] = (book: bk, boxes: [(evil, 1, a), (b, 1, a)]);
  }
  {
    // an administrator removes x; x comes back on an invite another member made before that removal
    final bk = await base();
    await bk.put('add', a, {...x.keys, 'role': 'member'});
    await bk.put('invite', b, _invite(ik));
    await bk.put('remove', a, {'dev': x.id}, hours: 1);
    await bk.join(x, ik, hours: 2);
    cases['removedJoinsOnOthersInvite'] = (book: bk, boxes: [(x, 2, a)]);
  }
  {
    // the same device on an invite made after its removal: suspect until a member vouches for it
    final bk = await base();
    await bk.put('add', a, {...x.keys, 'role': 'member'});
    await bk.put('remove', a, {'dev': x.id}, hours: 1);
    await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id], 'kc': 'x'}, hours: 1);
    await bk.put('invite', b, _invite(ik), hours: 2);
    await bk.join(x, ik, hours: 3);
    cases['removedDeviceNewInvite'] = (book: bk, boxes: [(x, 3, a)]);
  }
  {
    // honest: after a removal a member makes a new invite and a new person joins; one who left by itself may rejoin; a
    // member lets a removed device back in directly
    final bk = await base();
    await bk.put('add', a, {...x.keys, 'role': 'member'});
    await bk.put('add', a, {...m2.keys, 'role': 'member'});
    await bk.put('remove', a, {'dev': x.id}, hours: 1);
    await bk.put('remove', m2, {'dev': m2.id}, hours: 1);
    await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id], 'kc': 'x'}, hours: 1);
    await bk.put('invite', b, _invite(ik), hours: 2);
    await bk.join(m, ik, hours: 3);
    await bk.join(m2, ik, hours: 3);
    await bk.put('add', a, {...x.keys, 'role': 'member'}, hours: 4);
    cases['honestAfterRemoval'] = (book: bk, boxes: [(a, 2, m), (a, 2, x)]);
  }
  {
    // a child removes a parent, a plain member an administrator, an unconfirmed new phone of an administrator
    // the other administrator: flagged (no_authority), the chain stays as it is
    final kid = await _dev(10), adm2 = await _dev(11), np = await _dev(12);
    final bk = await base();
    await bk.put('add', a, {...kid.keys, 'role': 'child'});
    await bk.put('add', a, {...adm2.keys, 'role': 'admin'});
    await bk.put('add', b, {...np.keys, 'role': 'member', 'via': 'phone', 'for': [a.id]});
    await bk.put('remove', np, {'dev': adm2.id}, hours: 1);
    await bk.put('remove', b, {'dev': a.id}, hours: 1);
    await bk.put('remove', kid, {'dev': b.id}, hours: 1);
    cases['removalWithoutAuthority'] = (book: bk, boxes: []);
  }
  {
    // the honest removals stay clean: an administrator removes a member; a member its watch, its web dashboard,
    // its own other phone and someone's unconfirmed new phone; a confirmed new phone of an administrator another administrator
    final kid = await _dev(10), adm2 = await _dev(11), np = await _dev(12), np2 = await _dev(13);
    final bk = await base();
    await bk.put('add', a, {...m.keys, 'role': 'member'});
    await bk.put('add', a, {...kid.keys, 'role': 'child'});
    await bk.put('add', b, {...w.keys, 'role': watchRole, 'of': b.id});
    await bk.put('remove', b, {'dev': w.id});
    await bk.put('add', b, {...web.keys, 'role': 'viewer'});
    await bk.put('remove', b, {'dev': web.id});
    await bk.put('add', a, {...ph.keys, 'role': 'member', 'via': 'phone', 'for': [b.id]});
    await bk.put('remove', ph, {'dev': b.id}, hours: 1);
    await bk.put('add', a, {...np2.keys, 'role': 'member', 'via': 'phone', 'for': [kid.id]});
    await bk.put('remove', m, {'dev': np2.id}, hours: 1);
    await bk.put('add', a, {...adm2.keys, 'role': 'admin'});
    await bk.put('add', m, {...np.keys, 'role': 'member', 'via': 'phone', 'for': [a.id]});
    await bk.put('confirm', a, np.keys, hours: 2);
    await bk.put('remove', np, {'dev': adm2.id}, hours: 2);
    await bk.put('remove', a, {'dev': m.id}, hours: 2);
    cases['honestRemovals'] = (book: bk, boxes: []);
  }
  {
    // removed x comes back on a member's newer invite (removed_member, the server refuses it too) and, after leaving,
    // on an administrator's newer invite (clean, as the server lets it in)
    final bk = await base();
    await bk.put('add', a, {...x.keys, 'role': 'member'});
    await bk.put('remove', a, {'dev': x.id}, hours: 1);
    await bk.put('invite', b, _invite(ik), hours: 2);
    await bk.join(x, ik, hours: 2);
    await bk.put('remove', x, {'dev': x.id}, hours: 3);
    await bk.put('invite', a, _invite(ik2, uses: 1), hours: 3);
    await bk.join(x, ik2, hours: 3);
    cases['adminInviteAfterRemoval'] = (book: bk, boxes: [(x, 1, a)]);
  }
  {
    // b's number admits ph via the phone (unconfirmed); ph brings in a watch, a web dashboard and, on its own
    // invite, x; b says "this wasn't me" within the day (removes ph): all three are suspect (removed_unproven), x's key refused
    final bk = await base();
    await bk.put('add', a, {...ph.keys, 'role': 'member', 'via': 'phone', 'for': [b.id]});
    await bk.put('add', ph, {...w.keys, 'role': watchRole});
    await bk.put('add', ph, {...web.keys, 'role': 'viewer'});
    await bk.put('invite', ph, _invite(ik));
    await bk.join(x, ik, hours: 1);
    await bk.put('remove', b, {'dev': ph.id}, hours: 2);
    cases['vetoedPhoneBrought'] = (book: bk, boxes: [(x, 1, a), (a, 1, b)]);
  }
  {
    // honest: the same phone confirmed before it brings in anything, or removed only after its first day, or leaving by
    // itself: what it brought in stays clean
    final bk = await base();
    final np = await _dev(12), w2 = await _dev(13);
    await bk.put('add', a, {...ph.keys, 'role': 'member', 'via': 'phone', 'for': [b.id]});
    await bk.put('confirm', b, ph.keys, hours: 1);
    await bk.put('add', ph, {...w.keys, 'role': watchRole}, hours: 1);
    await bk.put('remove', b, {'dev': ph.id}, hours: 2);
    await bk.put('add', a, {...np.keys, 'role': 'member', 'via': 'phone', 'for': [b.id]}, hours: 3);
    await bk.put('add', np, {...w2.keys, 'role': watchRole}, hours: 30);
    await bk.put('remove', b, {'dev': np.id}, hours: 40);
    await bk.put('add', a, {...m.keys, 'role': 'member', 'via': 'phone', 'for': [b.id]}, hours: 41);
    await bk.put('add', m, {...web.keys, 'role': 'viewer'}, hours: 41);
    await bk.put('remove', m, {'dev': m.id}, hours: 42);
    cases['honestPhoneBrought'] = (book: bk, boxes: []);
  }

  final out = <String, Object?>{};
  for (final MapEntry(key: name, value: c) in cases.entries) {
    final st = await c.book.st;
    out[name] = {
      'entries': [for (final e in c.book.log) e.toJson()],
      'expect': policySummary(st),
      'boxes': [
        for (final (by, epoch, to) in c.boxes)
          {
            'by': by.id,
            'epoch': epoch,
            'device': to.id,
            'sig': await signKeyBox(by.sign, _circle, epoch, to.id, 'box'),
            'trusted': await keyBoxTrusted(st, _circle, epoch, to.id, 'box', by: by.id, sig: await signKeyBox(by.sign, _circle, epoch, to.id, 'box')),
          },
      ],
    };
  }
  return {'circle': _circle, 'cases': out};
}
