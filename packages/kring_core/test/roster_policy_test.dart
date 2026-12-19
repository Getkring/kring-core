// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Local roster policy (roster_policy.dart): entries every app version accepts but no honest app writes. The roster
// itself must read exactly as before (old apps keep the same chain), while honest apps flag the entry, never hand the
// device a key and never take one from it. Attacks first (each must fail), then the honest flows that must keep working.
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';

class Dev {
  Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final DeviceKeyPair box;
  Map<String, Object?> get keys => {'dev': id, 'box': b64urlEncode(box.publicKey), 'sig': sign.pk};
  static Future<Dev> make(int n) async =>
      Dev('0190a1b2-0000-7000-8000-${n.toRadixString(16).padLeft(12, '0')}', await SignKeyPair.generate(), await DeviceKeyPair.generate());
}

/// A roster built entry by entry, as devices would write it.
class Log {
  var entries = <RosterEntry>[];
  late RosterState st;
  Future<void> start() async => st = await verifyRoster(circle, const []);
  Future<RosterEntry> put(String op, Dev by, Map<String, Object?> f, {DateTime? now, SignKeyPair? self, SignKeyPair? invite}) async {
    final e = await rosterEntry(st, op, by.id, f, signer: by.sign, self: self, invite: invite, now: now);
    entries = [...entries, e];
    st = await verifyRoster(circle, entries);
    return e;
  }

  /// [d] joins on the invite with key [ik].
  Future<RosterEntry> join(Dev d, SignKeyPair ik, {DateTime? now}) =>
      put('add', d, {...d.keys, 'role': 'member', 'inv': ik.pk}, self: d.sign, invite: ik, now: now);
}

Future<bool> boxTrusted(RosterState st, Dev signer, int epoch, String to) async =>
    keyBoxTrusted(st, circle, epoch, to, 'box', by: signer.id, sig: await signKeyBox(signer.sign, circle, epoch, to, 'box'));

void main() {
  final t0 = DateTime.utc(2026, 11, 1, 10);
  DateTime at(int hours) => t0.add(Duration(hours: hours));
  late Dev a, b, m, m2, web, evil, x;
  late Log log;

  setUp(() async {
    a = await Dev.make(0xa);
    b = await Dev.make(0xb);
    m = await Dev.make(0xc);
    m2 = await Dev.make(0xd);
    web = await Dev.make(0xe);
    evil = await Dev.make(0xee);
    x = await Dev.make(0xf);
    log = Log();
    await log.start();
    await log.put('create', a, {...a.keys, 'role': 'admin'}, now: t0);
  });

  Map<String, Object?> invite(SignKeyPair ik, {int hours = 72, int uses = 5, String role = 'member'}) =>
      {'ipk': ik.pk, 'uses': uses, 'exp': at(hours).millisecondsSinceEpoch, 'role': role};

  group('a removed member comes back on its own invite', () {
    test('the join is suspect: no key to it, none from it, and the admin revokes the invite', () async {
      await log.put('add', a, {...m.keys, 'role': 'member'}, now: t0);
      final ik = await SignKeyPair.generate();
      await log.put('invite', m, invite(ik), now: t0);
      await log.put('remove', a, {'dev': m.id}, now: at(1));
      // the removing admin's rotation revokes the removed member's open invite (older apps honour that too)
      expect(invitesToRevoke(log.st, a.id), [ik.pk]);
      await log.put('keys', a, {'e': 1, 'to': [a.id], 'kc': 'x'}, now: at(1));
      // without the revocation the roster rules still admit the join, for every app version alike ...
      await log.join(m2, ik, now: at(2));
      expect(log.st.ok, isTrue);
      expect(log.st.members[m2.id]?.verified, isTrue);
      // ... but the policy flags it, at its place in the chain
      final p = rosterPolicy(log.st);
      expect(p.suspect[m2.id], SuspectReason.removedInviter);
      expect(p.members(log.st), {m2.id});
      expect(p.acts.single, (n: 5, op: 'add', by: m2.id, dev: m2.id, epoch: null, reason: SuspectReason.removedInviter));
      expect(await boxTrusted(log.st, m2, 2, a.id), isFalse, reason: 'no circle key from it');
    });

    test('with the revocation the roster itself refuses the join', () async {
      await log.put('add', a, {...m.keys, 'role': 'member'}, now: t0);
      final ik = await SignKeyPair.generate();
      await log.put('invite', m, invite(ik), now: t0);
      await log.put('remove', a, {'dev': m.id}, now: at(1));
      await log.put('keys', a, {'e': 1, 'to': [a.id], 'kc': 'x', 'revoke': invitesToRevoke(log.st, a.id)}, now: at(1));
      await log.join(m2, ik, now: at(2));
      expect(log.st.members.containsKey(m2.id), isFalse);
      expect(log.st.rejected.single.reason, RosterReject.inviteUsed);
    });

    test('a member that removes someone cannot revoke their invite (the roster would ignore it); the policy still holds', () async {
      await log.put('add', a, {...b.keys, 'role': 'member'}, now: t0);
      await log.put('add', a, {...m.keys, 'role': 'member'}, now: t0);
      final ik = await SignKeyPair.generate();
      await log.put('invite', m, invite(ik), now: t0);
      await log.put('remove', b, {'dev': m.id}, now: at(1));
      expect(invitesToRevoke(log.st, b.id), isEmpty);
      expect(invitesToRevoke(log.st, a.id), [ik.pk]);
      await log.join(m2, ik, now: at(2));
      expect(rosterPolicy(log.st).suspect[m2.id], SuspectReason.removedInviter);
    });

    test('a member that left on its own voids its invites too', () async {
      await log.put('add', a, {...m.keys, 'role': 'member'}, now: t0);
      final ik = await SignKeyPair.generate();
      await log.put('invite', m, invite(ik), now: t0);
      await log.put('remove', m, {'dev': m.id}, now: at(1));
      await log.join(m2, ik, now: at(2));
      expect(rosterPolicy(log.st).suspect[m2.id], SuspectReason.removedInviter);
    });

    test('a member scanning its QR code clears it', () async {
      await log.put('add', a, {...m.keys, 'role': 'member'}, now: t0);
      final ik = await SignKeyPair.generate();
      await log.put('invite', m, invite(ik), now: t0);
      await log.put('remove', a, {'dev': m.id}, now: at(1));
      await log.join(m2, ik, now: at(2));
      await log.put('confirm', a, m2.keys, now: at(3));
      final p = rosterPolicy(log.st);
      expect(p.isSuspect(m2.id), isFalse);
      expect(p.acts.length, 1, reason: 'the join stays on record');
    });
  });

  group('a leaked link after its invite expired', () {
    test('a back-dated join after the rotation is suspect', () async {
      final ik = await SignKeyPair.generate();
      await log.put('invite', a, invite(ik), now: t0);
      // the inviter rotates once the invite expired; nothing else happens in this circle
      await log.put('keys', a, {'e': 2, 'to': [a.id], 'kc': 'x'}, now: at(73));
      // 30 days later: a join on the leaked link, dated 71 h after the invite
      await log.join(x, ik, now: at(71));
      expect(log.st.members.containsKey(x.id), isTrue, reason: 'the roster rules admit it, for every app version');
      expect(rosterPolicy(log.st).suspect[x.id], SuspectReason.staleInvite);
    });

    test('an eternal invite in a busy circle is suspect once the chain is past 72 h plus a day', () async {
      final ik = await SignKeyPair.generate();
      await log.put('invite', a, {'ipk': ik.pk, 'uses': 5, 'exp': 0}, now: t0);
      await log.put('add', a, {...b.keys, 'role': 'member'}, now: at(97));
      await log.join(x, ik, now: at(1));
      expect(rosterPolicy(log.st).suspect[x.id], SuspectReason.staleInvite);
    });
  });

  group('a web dashboard writes more than its own departure', () {
    setUp(() async {
      await log.put('add', a, {...b.keys, 'role': 'member'}, now: t0);
      // a phone pairs a session-only web dashboard
      await log.put('add', a, {...web.keys, 'role': 'viewer', 'exp': at(12).millisecondsSinceEpoch}, now: t0);
    });

    test('a member and an eternal invite it makes stay suspect after the dashboard is gone', () async {
      await log.put('add', web, {...evil.keys, 'role': 'member'}, now: at(1));
      final ik = await SignKeyPair.generate();
      await log.put('invite', web, {'ipk': ik.pk, 'uses': 1000, 'exp': 0}, now: at(1));
      await log.put('remove', a, {'dev': web.id}, now: at(2));
      await log.join(x, ik, now: at(3));
      expect(log.st.ok, isTrue);
      expect(log.st.members[evil.id]?.verified, isTrue, reason: 'the roster reads as before');
      final p = rosterPolicy(log.st);
      expect(p.suspect, {evil.id: SuspectReason.viewer, x.id: SuspectReason.suspectInviter});
      expect([for (final a in p.acts) (a.op, a.reason)],
          [('add', SuspectReason.viewer), ('invite', SuspectReason.viewer), ('add', SuspectReason.suspectInviter)]);
      expect(await boxTrusted(log.st, evil, 1, a.id), isFalse);
      // the admin revokes the dashboard's invite (places left) with the next key
      expect(invitesToRevoke(log.st, a.id), [ik.pk]);
    });

    test('its circle key, its removal of a real member and its hidden viewer are all flagged', () async {
      await log.put('add', web, {...evil.keys, 'role': 'viewer'}, now: at(1));
      await log.put('remove', web, {'dev': b.id}, now: at(1));
      await log.put('keys', web, {'e': 2, 'to': [a.id, evil.id], 'kc': 'x'}, now: at(1));
      expect(log.st.removed, contains(b.id), reason: 'old apps apply the removal, so the roster keeps it');
      final p = rosterPolicy(log.st);
      expect([for (final x in p.acts) (x.op, x.dev, x.epoch)], [('add', evil.id, null), ('remove', b.id, null), ('keys', null, 2)]);
      expect(p.isSuspect(evil.id), isTrue);
      expect(p.suspectEpoch(log.st, 2), isTrue);
      // no box of that key is accepted, from the dashboard or anyone else, and the dashboard never signs a key box
      expect(await boxTrusted(log.st, web, 2, a.id), isFalse);
      expect(await boxTrusted(log.st, a, 2, b.id), isFalse);
      expect(await boxTrusted(log.st, web, 1, a.id), isFalse);
    });

    test('a confirm by a dashboard proves nothing, a confirm by a member clears', () async {
      await log.put('add', web, {...evil.keys, 'role': 'member'}, now: at(1));
      await log.put('confirm', web, evil.keys, now: at(1));
      expect(rosterPolicy(log.st).isSuspect(evil.id), isTrue);
      expect(rosterPolicy(log.st).acts.last.op, 'confirm');
      await log.put('confirm', b, evil.keys, now: at(2));
      expect(rosterPolicy(log.st).isSuspect(evil.id), isFalse);
    });

    test('a phone admitted via the number and not confirmed yet does not clear a suspect device', () async {
      final ph = await Dev.make(0x10);
      await log.put('add', a, {...ph.keys, 'role': 'member', 'via': 'phone', 'for': [b.id]}, now: at(1));
      await log.put('add', web, {...evil.keys, 'role': 'member'}, now: at(1));
      await log.put('confirm', ph, evil.keys, now: at(30));
      expect(rosterPolicy(log.st).isSuspect(evil.id), isTrue);
      await log.put('confirm', a, ph.keys, now: at(31));
      await log.put('confirm', ph, evil.keys, now: at(31));
      expect(rosterPolicy(log.st).isSuspect(evil.id), isFalse, reason: 'once confirmed itself, it vouches');
    });

    test('a suspect device cannot make an honest join look late', () async {
      await log.put('add', web, {...evil.keys, 'role': 'member'}, now: at(1));
      final ik = await SignKeyPair.generate();
      // an invite without a role (older app): the roster rule takes the join's own time
      await log.put('invite', a, {'ipk': ik.pk, 'uses': 5, 'exp': at(73).millisecondsSinceEpoch}, now: at(1));
      await log.put('keys', web, {'e': 5, 'to': [a.id], 'kc': 'x'}, now: at(200));
      await log.put('add', evil, {...m.keys, 'role': 'member'}, now: at(300));
      await log.join(x, ik, now: at(2));
      expect(rosterPolicy(log.st).isSuspect(x.id), isFalse);
    });
  });

  group('honest flows stay clean', () {
    test('invite join within 72 h while the inviter is a member, also after an earlier rotation', () async {
      await log.put('add', a, {...b.keys, 'role': 'member'}, now: t0);
      await log.put('keys', a, {'e': 1, 'to': [a.id, b.id], 'kc': 'x'}, now: t0);
      final ik = await SignKeyPair.generate();
      await log.put('invite', b, invite(ik, uses: 2), now: at(1));
      await log.join(x, ik, now: at(70));
      await log.join(m, ik, now: at(71));
      final p = rosterPolicy(log.st);
      expect(p.acts, isEmpty);
      expect(p.suspect, isEmpty);
      expect(await boxTrusted(log.st, x, 2, a.id), isTrue, reason: 'a member that joined honestly rotates normally');
    });

    test('a child invite (24 h) and a clock a few hours off are fine', () async {
      final ik = await SignKeyPair.generate();
      await log.put('invite', a, invite(ik, hours: 24, role: 'child'), now: t0);
      await log.put('add', a, {...b.keys, 'role': 'member'}, now: at(30)); // another member's clock runs ahead
      await log.join(x, ik, now: at(23));
      expect(rosterPolicy(log.st).acts, isEmpty);
    });

    test('a dashboard paired by a phone, leaving on its own; phones via the number and watches', () async {
      await log.put('add', a, {...web.keys, 'role': 'viewer', 'exp': at(12).millisecondsSinceEpoch}, now: t0);
      await log.put('add', a, {...b.keys, 'role': 'member', 'via': 'phone', 'for': [a.id]}, now: t0);
      await log.put('add', a, {...m.keys, 'role': watchRole, 'of': a.id}, now: t0);
      await log.put('remove', web, {'dev': web.id}, now: at(1));
      await log.put('keys', a, {'e': 1, 'to': [a.id, b.id, m.id], 'kc': 'x'}, now: at(1));
      expect(rosterPolicy(log.st).acts, isEmpty);
      expect(rosterPolicy(log.st).suspect, isEmpty);
      expect(await boxTrusted(log.st, a, 1, b.id), isTrue);
    });

    test('the invitee of a member removed later, who joined before the removal, stays clean', () async {
      await log.put('add', a, {...m.keys, 'role': 'member'}, now: t0);
      final ik = await SignKeyPair.generate();
      await log.put('invite', m, invite(ik), now: t0);
      await log.join(x, ik, now: at(1));
      await log.put('remove', a, {'dev': m.id}, now: at(2));
      expect(rosterPolicy(log.st).suspect, isEmpty);
      expect(invitesToRevoke(log.st, a.id), [ik.pk], reason: 'the places left are revoked');
    });
  });

  group('memberHeldEpoch: what a member had, by the roster alone', () {
    test('creator from the start; a later member from its admission, then only keys entries naming it', () async {
      await log.put('keys', a, {'e': 1, 'to': [a.id], 'kc': 'x'}, now: t0);
      await log.put('keys', a, {'e': 2, 'to': [a.id], 'kc': 'x'}, now: t0);
      await log.put('add', a, {...b.keys, 'role': 'member'}, now: t0);
      await log.put('keys', a, {'e': 3, 'to': [a.id, b.id], 'kc': 'x'}, now: t0);
      await log.put('keys', a, {'e': 4, 'to': [a.id], 'kc': 'x'}, now: t0); // b left out (not in the roster then)
      expect([for (final e in [0, 1, 2, 3, 4, 5]) memberHeldEpoch(log.st, a.id, e)], [true, true, true, true, true, true]);
      expect([for (final e in [0, 1, 2, 3, 4, 5]) memberHeldEpoch(log.st, b.id, e)], [false, false, true, true, false, true]);
      await log.put('remove', a, {'dev': b.id}, now: t0);
      expect(memberHeldEpoch(log.st, b.id, 5), isFalse, reason: 'removed at epoch 4');
      expect(memberHeldEpoch(log.st, b.id, 3), isTrue);
      expect(memberHeldEpoch(log.st, x.id, 0), isFalse, reason: 'never a member');
    });
  });

  group('a member removed by someone else comes back on another member\'s invite', () {
    late SignKeyPair ik;
    setUp(() async {
      ik = await SignKeyPair.generate();
      await log.put('add', a, {...b.keys, 'role': 'member'}, now: t0);
      await log.put('add', a, {...x.keys, 'role': 'member'}, now: t0);
      // bram's family link: 5 uses, 72 hours
      await log.put('invite', b, invite(ik), now: t0);
    });

    test('before any new key: the join is stale, x gets no key and the admin revokes the link', () async {
      await log.put('remove', a, {'dev': x.id}, now: at(1));
      expect(invitesToRevoke(log.st, a.id), [ik.pk], reason: 'the removal voids every invite made before it');
      expect(invitesToRevoke(log.st, b.id), [ik.pk], reason: 'and bram revokes his own');
      await log.join(x, ik, now: at(2));
      expect(log.st.members[x.id]?.verified, isTrue, reason: 'the roster rules are unchanged: old apps read the same chain');
      final p = rosterPolicy(log.st);
      expect(p.suspect[x.id], SuspectReason.staleInvite);
      expect(p.members(log.st), {x.id});
      expect(await boxTrusted(log.st, x, 2, a.id), isFalse);
    });

    test('with a new device id it is the same attack: the invite is stale, not the device', () async {
      await log.put('remove', a, {'dev': x.id}, now: at(1));
      await log.join(evil, ik, now: at(2));
      expect(rosterPolicy(log.st).suspect[evil.id], SuspectReason.staleInvite);
    });

    test('the removed device on an invite made after its removal is suspect too', () async {
      await log.put('remove', a, {'dev': x.id}, now: at(1));
      await log.put('keys', a, {'e': 2, 'to': [a.id, b.id], 'kc': 'x', 'revoke': invitesToRevoke(log.st, a.id)}, now: at(1));
      final ik2 = await SignKeyPair.generate();
      await log.put('invite', b, invite(ik2, hours: 80), now: at(2));
      expect(invitesToRevoke(log.st, a.id), isEmpty, reason: 'an invite made after the removal stands');
      await log.join(x, ik2, now: at(3));
      expect(rosterPolicy(log.st).suspect[x.id], SuspectReason.removedMember);
      // a member that vouches (QR code) clears it
      await log.put('confirm', a, x.keys, now: at(4));
      expect(rosterPolicy(log.st).suspect, isEmpty);
    });

    test('honest: new invites after a removal admit new people; a self-removal voids only the leaver\'s invites', () async {
      await log.put('remove', a, {'dev': x.id}, now: at(1));
      await log.put('keys', a, {'e': 2, 'to': [a.id, b.id], 'kc': 'x', 'revoke': invitesToRevoke(log.st, a.id)}, now: at(1));
      expect(log.st.revokedInvites, contains(ik.pk));
      final ik2 = await SignKeyPair.generate();
      await log.put('invite', b, invite(ik2, hours: 80), now: at(2));
      await log.join(m, ik2, now: at(3));
      await log.put('remove', m, {'dev': m.id}, now: at(4));
      await log.join(m2, ik2, now: at(5));
      await log.join(m, ik2, now: at(6));
      final p = rosterPolicy(log.st);
      expect(p.suspect, isEmpty);
      expect(p.acts, isEmpty);
      // a member lets x back in directly: a deliberate decision, clean
      await log.put('add', a, {...x.keys, 'role': 'member'}, now: at(7));
      expect(rosterPolicy(log.st).suspect, isEmpty);
    });
  });
}
