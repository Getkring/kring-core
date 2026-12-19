// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Invite cases for the shared vector (tool/vector.dart → web/test/core-vector.json, key `invites`): rosters with invites,
// joins, expiry and revocation, with Dart's membership and rotation verdicts. web/test/invite-vector.test.js checks that
// web/js/roster.js decides the same; test/invite_rules_test.dart checks the verdicts against the policy.
import 'package:kring_core/kring_core.dart';

const _circle = '01a1c220-0000-7000-8000-0000000000c1';
const _t0 = 1765800000000;
const _hour = 3600 * 1000;

class _Dev {
  _Dev(this.id, this.sign);
  final String id;
  final SignKeyPair sign;
  Map<String, Object?> get keys => {'dev': id, 'box': b64urlEncode(List.filled(32, id.codeUnitAt(35))), 'sig': sign.pk};
}

Future<_Dev> _dev(int n) async => _Dev('01a1c511-0000-7000-8000-${n.toRadixString(16).padLeft(12, '0')}', await SignKeyPair.fromSeed(List.filled(32, n)));

class _Book {
  final log = <RosterEntry>[];
  Future<RosterState> get st => verifyRoster(_circle, log);
  Future<void> put(String op, _Dev by, Map<String, Object?> f, {int at = 0, SignKeyPair? self, SignKeyPair? invite}) async =>
      log.add(await rosterEntry(await st, op, by.id, f, signer: by.sign, self: self, invite: invite, now: DateTime.fromMillisecondsSinceEpoch(_t0 + at)));
}

/// Expected rotation verdicts per case: (who, hours after t0) → due. The policy as written down.
const inviteExpect = <String, Map<String, bool>>{
  // admin A invites with 5 places; B (member) is a bystander; J1, J2 joined
  'twoJoinedOpen': {'a@2': false, 'b@2': false, 'j2@2': false, 'a@71': false, 'a@73': true, 'b@73': false, 'b@74.5': true},
  'lastPlaceUsed': {'a@3': true, 'j2@3': true, 'j1@3': false, 'b@3': false, 'b@4.5': true},
  'revoked': {'a@2': false, 'b@100': false},
  'joinAfterRevoke': {'a@2': false},
  'expiryBeyond72h': {'a@71': false, 'a@73': true},
  'keyedAfterInvite': {'a@100': false},
  'zeroUses': {'a@0.5': true, 'b@0.5': false, 'b@2': true},
  'revokeByOutsider': {'a@2': false},
  'revokeBySelfMadeAdmin': {'a@2': false},
  'revokeByAdminMadeAdmin': {'a@2': false},
  // a link without the circle key: used up or expired, nobody replaces a key for it
  'keylessLastPlaceUsed': {'a@3': false, 'j2@3': false, 'b@4.5': false, 'b@100': false},
  'keylessExpired': {'a@73': false, 'b@74.5': false},
};

Future<Map<String, Object?>> inviteVector() async {
  final a = await _dev(0x21), b = await _dev(0x22), j1 = await _dev(0x23), j2 = await _dev(0x24), j3 = await _dev(0x25);
  final who = {'a': a, 'b': b, 'j1': j1, 'j2': j2, 'j3': j3};
  final i1 = await SignKeyPair.fromSeed(List.filled(32, 0x31));
  final exp72 = _t0 + 72 * _hour;

  Future<_Book> base({int uses = 5, int exp = 0, bool keyless = false}) async {
    final bk = _Book();
    await bk.put('create', a, {...a.keys, 'role': 'admin'});
    await bk.put('add', a, {...b.keys, 'role': 'member'});
    await bk.put('invite', a, {'ipk': i1.pk, 'uses': uses, 'exp': exp == 0 ? exp72 : exp, 'role': 'member', if (keyless) 'kl': 1});
    return bk;
  }

  Future<void> join(_Book bk, _Dev d, int at) => bk.put('add', d, {...d.keys, 'role': 'member', 'inv': i1.pk}, at: at, self: d.sign, invite: i1);

  final cases = <String, _Book>{};
  var bk = await base();
  await join(bk, j1, _hour);
  await join(bk, j2, 2 * _hour);
  cases['twoJoinedOpen'] = bk;

  bk = await base(uses: 2);
  await join(bk, j1, _hour);
  await join(bk, j2, 3 * _hour);
  cases['lastPlaceUsed'] = bk;

  bk = await base();
  await join(bk, j1, _hour);
  await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id, j1.id], 'revoke': [i1.pk]}, at: _hour + 1);
  cases['revoked'] = bk;

  bk = await base();
  await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id], 'revoke': [i1.pk]}, at: _hour);
  await join(bk, j3, _hour + 2); // the link no longer admits anyone
  cases['joinAfterRevoke'] = bk;

  bk = await base(exp: _t0 + 500 * _hour);
  cases['expiryBeyond72h'] = bk;

  bk = await base();
  await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id]}, at: _hour);
  cases['keyedAfterInvite'] = bk;

  bk = await base(uses: 0);
  cases['zeroUses'] = bk;

  // B (a member, not the inviter, not an admin) tries to revoke A's invite: ignored, the key itself counts
  bk = await base();
  await bk.put('keys', b, {'e': 2, 'to': [a.id, b.id], 'revoke': [i1.pk, 'nonsense', 7]}, at: _hour);
  await join(bk, j3, 2 * _hour);
  cases['revokeByOutsider'] = bk;

  // B, a plain member (or an unproven phone via the number), adds a device of its own as
  // `admin`; that device revokes A's invite. Only an admin grants admin, so the list is ignored and j3 still joins.
  bk = await base();
  await bk.put('add', b, {...j2.keys, 'role': 'admin'});
  await bk.put('keys', j2, {'e': 2, 'to': [a.id, b.id, j2.id], 'revoke': [i1.pk]}, at: _hour);
  await join(bk, j3, 2 * _hour);
  cases['revokeBySelfMadeAdmin'] = bk;

  // an admin that an admin added may still revoke
  bk = await base();
  await bk.put('add', a, {...j2.keys, 'role': 'admin'});
  await bk.put('keys', j2, {'e': 2, 'to': [a.id, b.id, j2.id], 'revoke': [i1.pk]}, at: _hour);
  await join(bk, j3, 2 * _hour);
  cases['revokeByAdminMadeAdmin'] = bk;

  bk = await base(uses: 2, keyless: true);
  await join(bk, j1, _hour);
  await join(bk, j2, 3 * _hour);
  cases['keylessLastPlaceUsed'] = bk;

  bk = await base(keyless: true);
  cases['keylessExpired'] = bk;

  final out = <String, Object?>{};
  for (final c in cases.entries) {
    final st = await c.value.st;
    final due = <String, bool>{};
    for (final q in inviteExpect[c.key]!.keys) {
      final [name, hours] = q.split('@');
      due[q] = inviteRotationDue(st, who[name]!.id, now: _t0 + (double.parse(hours) * _hour).round());
    }
    out[c.key] = {
      'entries': [for (final e in c.value.log) e.toJson()],
      'members': (st.members.keys.toList()..sort()),
      'revoked': st.revokedInvites.toList()..sort(),
      'invites': [
        for (final i in invitesOf(st))
          {'ipk': i.ipk, 'by': i.by, 'uses': i.uses, 'n': i.n, 'created': i.created, 'deadline': i.deadline, 'revoked': i.revoked, 'joined': [for (final j in i.joined) [j.device, j.t]], 'keyedAfter': i.keyedAfter, 'keyless': i.keyless},
      ],
      'due': due,
    };
  }
  return {'circle': _circle, 't0': _t0, 'who': {for (final w in who.entries) w.key: w.value.id}, 'cases': out};
}
