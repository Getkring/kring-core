// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// The invite link without a circle key: its format, what an earlier app makes of it, and who the roster says must be
// handed the current key (`handoverDue`). The rotation verdicts for keyless invites are in the shared invite vector
// (invite_rules_test.dart, also checked in the browser).
import 'dart:typed_data';

import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const _circle = '01a1c220-0000-7000-8000-0000000000c7';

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
  Future<RosterEntry> put(String op, _Dev by, Map<String, Object?> f, {SignKeyPair? self, SignKeyPair? invite}) async {
    final e = await rosterEntry(await st, op, by.id, f, signer: by.sign, self: self, invite: invite);
    log.add(e);
    return e;
  }
}

void main() {
  final seed = Uint8List.fromList(List.generate(32, (i) => i + 1));
  final hash = 'h' * 22;

  group('link', () {
    test('four parts, no circle key, and it reads back', () {
      final inv = Invite(circleId: _circle, code: 'c0de_-1', inviteSeed: seed, entryHash: hash);
      final link = inv.toLink('https://app.example.org/');
      expect(link, 'https://app.example.org/j/#j2=$_circle.c0de_-1.${b64urlEncode(seed)}.$hash');
      final back = Invite.tryParse(link)!;
      expect(back.keyless, isTrue);
      expect(back.signed, isTrue);
      expect(back.key, isNull);
      expect(back.inviteSeed, seed);
      expect(back.entryHash, hash);
      expect(back.circleId, _circle);
      expect(back.code, 'c0de_-1');
    });

    test('found inside a sentence, a custom scheme or with an upper-case circle id', () {
      final part = 'j2=$_circle.c0de.${b64urlEncode(seed)}.$hash';
      expect(Invite.tryParse('Join us: https://app.example.org/j/#$part.')!.entryHash, hash);
      expect(Invite.tryParse('kring://join?$part')!.keyless, isTrue);
      expect(Invite.tryParse(part.replaceFirst(_circle, _circle.toUpperCase()))!.circleId, _circle);
    });

    test('whole or not at all: truncated, padded or with a fifth part is no invite', () {
      final part = 'j2=$_circle.c0de.${b64urlEncode(seed)}.$hash';
      expect(Invite.tryParse(part.substring(0, part.length - 1)), isNull);
      expect(Invite.tryParse('${part}A'), isNull);
      expect(Invite.tryParse('$part.${'x' * 10}'), isNull);
      expect(Invite.tryParse('xj2=${part.substring(3)}'), isNull, reason: 'j2= must start the part');
      expect(Invite.tryParse(part.replaceFirst(b64urlEncode(seed), 's' * 42)), isNull);
    });

    test('an earlier app cannot read it: its pattern does not match, so the invite seed is never taken for a circle key', () {
      // the pattern of every app before the keyless link
      final before = RegExp(r'j=([0-9a-fA-F-]{36})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)(?:\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{22}))?');
      final link = Invite(circleId: _circle, code: 'c0de', inviteSeed: seed, entryHash: hash).toLink('https://app.example.org');
      expect(before.hasMatch(link), isFalse);
    });

    test('a link with the key from an earlier app still parses and is written back unchanged', () {
      final key = Uint8List.fromList(List.filled(32, 9));
      final link = 'https://app.example.org/j/#j=$_circle.c0de.${b64urlEncode(key)}.${b64urlEncode(seed)}.$hash';
      final inv = Invite.tryParse(link)!;
      expect(inv.keyless, isFalse);
      expect(inv.key, key);
      expect(inv.toLink('https://app.example.org'), link);
      expect(Invite.tryParse('https://app.example.org/j/#j=$_circle.c0de.${b64urlEncode(key)}')!.signed, isFalse);
    });
  });

  group('hand-over', () {
    late _Dev a, b, j1, j2;
    late SignKeyPair ik;
    late _Book bk;

    setUp(() async {
      a = await _dev(0x41);
      b = await _dev(0x42);
      j1 = await _dev(0x43);
      j2 = await _dev(0x44);
      ik = await SignKeyPair.fromSeed(List.filled(32, 0x51));
      bk = _Book();
      await bk.put('create', a, {...a.keys, 'role': 'admin'});
      await bk.put('add', a, {...b.keys, 'role': 'member'});
    });

    Future<void> invite({bool keyless = true, int uses = 5}) =>
        bk.put('invite', a, {'ipk': ik.pk, 'uses': uses, 'exp': 0, 'role': 'member', if (keyless) 'kl': 1});
    Future<void> join(_Dev d) => bk.put('add', d, {...d.keys, 'role': 'member', 'inv': ik.pk}, self: d.sign, invite: ik);

    test('nobody before a join; every joiner on a keyless invite after it', () async {
      await invite();
      expect(handoverDue(await bk.st), isEmpty);
      await join(j1);
      expect(handoverDue(await bk.st), [j1.id]);
      await join(j2);
      expect(handoverDue(await bk.st).toSet(), {j1.id, j2.id});
      expect(invitesOf(await bk.st).single.keyless, isTrue);
    });

    test('a new circle key that names the joiner ends it: that key is theirs already', () async {
      await invite();
      await join(j1);
      await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id, j1.id]});
      expect(handoverDue(await bk.st), isEmpty);
    });

    test('never for a join on a link that held the key, a member added directly, or someone removed', () async {
      await invite(keyless: false);
      await join(j1);
      expect(handoverDue(await bk.st), isEmpty, reason: 'that link gave the key itself');
      await bk.put('add', a, {...j2.keys, 'role': 'member'});
      expect(handoverDue(await bk.st), isEmpty);

      bk = _Book();
      await bk.put('create', a, {...a.keys, 'role': 'admin'});
      await invite();
      await join(j1);
      await bk.put('remove', a, {'dev': j1.id});
      expect(handoverDue(await bk.st), isEmpty);
    });

    test('a join the roster refuses (the invite is full) is no member, so nothing is due for it', () async {
      await invite(uses: 1);
      await join(j1);
      await join(j2);
      final st = await bk.st;
      expect(st.members.keys, isNot(contains(j2.id)));
      expect(handoverDue(st), [j1.id]);
    });

    test('a join on a keyless invite after a newer key is clean (the server keeps that invite open), and listed for the key', () async {
      await invite();
      await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id]});
      await join(j1);
      final st = await bk.st;
      expect(handoverDue(st), [j1.id]);
      expect(rosterPolicy(st).isSuspect(j1.id), isFalse);
      expect(rosterPolicy(st).acts, isEmpty);
      // an app from before keyless invites still voids the invite at that key
      expect(rosterPolicy(st, asOlderApps: true).suspect[j1.id], SuspectReason.staleInvite);
    });

    test('a link that held the key is still void after a newer key, and a keyless one after a removal of someone else', () async {
      await invite(keyless: false);
      await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id]});
      await join(j1);
      expect(rosterPolicy(await bk.st).suspect[j1.id], SuspectReason.staleInvite);

      bk = _Book();
      await bk.put('create', a, {...a.keys, 'role': 'admin'});
      await bk.put('add', a, {...b.keys, 'role': 'member'});
      await invite();
      await bk.put('remove', a, {'dev': b.id});
      await join(j1);
      expect(rosterPolicy(await bk.st).suspect[j1.id], SuspectReason.staleInvite, reason: 'a removed person must not come back on a link');
    });
  });

  group('an invite for five people, and the newcomer\'s own key after five minutes', () {
    late _Dev a, old, p1, p2, p3, p4, p5;
    late SignKeyPair ik;
    late _Book bk;

    setUp(() async {
      a = await _dev(0x61);
      old = await _dev(0x62);
      p1 = await _dev(0x63);
      p2 = await _dev(0x64);
      p3 = await _dev(0x65);
      p4 = await _dev(0x66);
      p5 = await _dev(0x67);
      ik = await SignKeyPair.fromSeed(List.filled(32, 0x71));
      bk = _Book();
      await bk.put('create', a, {...a.keys, 'role': 'admin'});
      // a member whose phone runs an app from before keyless invites
      await bk.put('add', a, {...old.keys, 'role': 'member'});
      await bk.put('invite', a, {'ipk': ik.pk, 'uses': 5, 'exp': 0, 'role': 'member', 'kl': 1});
    });

    Future<void> join(_Dev d) => bk.put('add', d, {...d.keys, 'role': 'member', 'inv': ik.pk}, self: d.sign, invite: ik);
    Future<void> confirm(_Dev by, _Dev d) async => bk.put('confirm', by, {...d.keys});

    test('nobody answered person 1, who made the next key: persons 2 to 5 still join cleanly, in this app and, once confirmed, in an older one', () async {
      await join(p1);
      expect(ownKeyAllowed(await bk.st, p1.id), isTrue, reason: 'no key came between the invite and its join');
      await bk.put('keys', p1, {'e': 2, 'to': [a.id, old.id, p1.id]});
      for (final p in [p2, p3, p4, p5]) {
        await join(p);
      }
      var st = await bk.st;
      expect(st.members.keys, containsAll([p2.id, p3.id, p4.id, p5.id]), reason: 'the roster admits all five');
      expect(rosterPolicy(st).acts, isEmpty, reason: 'no alarm and no refused key in this app');
      expect(handoverDue(st).toSet(), {p2.id, p3.id, p4.id, p5.id}, reason: 'each gets the current key from a member');
      // an older app holds them suspect: it would alarm, seal them nothing and refuse their keys
      final older = rosterPolicy(st, asOlderApps: true);
      expect(older.suspect.keys.toSet(), {p2.id, p3.id, p4.id, p5.id});
      expect(older.suspect.values.toSet(), {SuspectReason.staleInvite});
      // so none of them makes a key of its own, however long it waits
      for (final p in [p2, p3, p4, p5]) {
        expect(ownKeyAllowed(st, p.id), isFalse);
      }
      // a member with this app (the inviter, or person 1) confirms them; the older member cannot and is not asked
      expect(olderAppsConfirmDue(st, a.id).toSet(), {p2.id, p3.id, p4.id, p5.id});
      expect(olderAppsConfirmDue(st, p1.id).toSet(), {p2.id, p3.id, p4.id, p5.id});
      expect(olderAppsConfirmDue(st, p2.id), isEmpty, reason: 'an older app does not count its confirmation yet');
      for (final p in [p2, p3, p4, p5]) {
        await confirm(a, p);
      }
      st = await bk.st;
      expect(rosterPolicy(st, asOlderApps: true).suspect, isEmpty, reason: 'the older app clears them by the confirmations');
      expect(rosterPolicy(st).acts, isEmpty);
      expect(olderAppsConfirmDue(st, a.id), isEmpty, reason: 'once is enough');
      expect(ownKeyAllowed(st, p3.id), isTrue);
      // a key person 3 makes now is no suspect act for either app version
      await bk.put('keys', p3, {'e': 3, 'to': [a.id, old.id, p1.id, p2.id, p3.id, p4.id, p5.id]});
      st = await bk.st;
      expect(rosterPolicy(st, asOlderApps: true).suspectEpoch(st, 3), isFalse);
      expect(rosterPolicy(st).suspectEpoch(st, 3), isFalse);
    });

    test('a chain: person 2 (after the new key) invites C before anyone confirmed it; C and the next one on that link are confirmed too', () async {
      await join(p1);
      await bk.put('keys', p1, {'e': 2, 'to': [a.id, old.id, p1.id]});
      await join(p2);
      final ik2 = await SignKeyPair.fromSeed(List.filled(32, 0x72));
      await bk.put('invite', p2, {'ipk': ik2.pk, 'uses': 5, 'exp': 0, 'role': 'member', 'kl': 1});
      await bk.put('add', p3, {...p3.keys, 'role': 'member', 'inv': ik2.pk}, self: p3.sign, invite: ik2);
      var st = await bk.st;
      expect(rosterPolicy(st).acts, isEmpty);
      final older = rosterPolicy(st, asOlderApps: true);
      expect(older.suspect, {p2.id: SuspectReason.staleInvite, p3.id: SuspectReason.suspectInviter});
      expect(ownKeyAllowed(st, p3.id), isFalse);
      expect(olderAppsConfirmDue(st, a.id).toSet(), {p2.id, p3.id});
      await confirm(a, p2);
      await confirm(a, p3);
      st = await bk.st;
      expect(rosterPolicy(st, asOlderApps: true).suspect, isEmpty);
      expect(ownKeyAllowed(st, p3.id), isTrue, reason: 'C is not left waiting for ever');
      // the next person on person 2's link: an older app still holds that invite suspect, so it is confirmed as well
      await bk.put('add', p4, {...p4.keys, 'role': 'member', 'inv': ik2.pk}, self: p4.sign, invite: ik2);
      st = await bk.st;
      expect(olderAppsConfirmDue(st, a.id), [p4.id]);
      expect(olderAppsConfirmDue(st, p3.id), [p4.id], reason: 'a confirmed member vouches for older apps too');
    });

    test('a phone once admitted via the number confirms the newcomer once it is confirmed itself, not before', () async {
      // the inviter's new phone, admitted via the number (a reinstall or a new phone), with nobody else on the new app
      final a2 = await _dev(0x68);
      await bk.put('add', a, {...a2.keys, 'role': 'member', 'via': 'phone', 'for': [a.id]});
      await join(p1);
      await bk.put('keys', p1, {'e': 2, 'to': [a.id, old.id, a2.id, p1.id]});
      await join(p2);
      var st = await bk.st;
      expect(rosterPolicy(st).phoneUnconfirmed, contains(a2.id));
      expect(olderAppsConfirmDue(st, a2.id), isEmpty, reason: 'an unconfirmed phone vouches for nobody, in no app version');
      // a member confirms that phone (its QR scanned): from then on it vouches like any member
      await confirm(old, a2);
      st = await bk.st;
      expect(rosterPolicy(st).phoneUnconfirmed, isNot(contains(a2.id)));
      expect(phoneJoinOf(st, a2.id)?.confirmed, isTrue, reason: 'its admission via the number stays on record');
      expect(olderAppsConfirmDue(st, a2.id), contains(p2.id));
      await confirm(a2, p2);
      expect(rosterPolicy(await bk.st, asOlderApps: true).suspect, isEmpty, reason: 'its confirmation counts for older apps');
    });

    test('a newcomer\'s own phone admitted via the number is never confirmed automatically while it is unconfirmed', () async {
      await join(p1);
      await bk.put('keys', p1, {'e': 2, 'to': [a.id, old.id, p1.id]});
      await join(p2);
      // before anyone confirmed p2, its new phone comes in via the number
      await bk.put('add', p2, {...p5.keys, 'role': 'member', 'via': 'phone', 'for': [p2.id]});
      var st = await bk.st;
      expect(rosterPolicy(st, asOlderApps: true).isSuspect(p5.id), isTrue);
      expect(rosterPolicy(st).phoneUnconfirmed, contains(p5.id));
      expect(olderAppsConfirmDue(st, a.id), [p2.id], reason: 'a confirmation would prove that phone: only a person does that (QR)');
      await confirm(a, p2);
      expect(olderAppsConfirmDue(await bk.st, a.id), isEmpty);
      // a person confirms the phone deliberately: then every app version takes it
      await confirm(a, p5);
      st = await bk.st;
      expect(rosterPolicy(st).phoneUnconfirmed, isNot(contains(p5.id)));
      expect(rosterPolicy(st, asOlderApps: true).suspect, isEmpty);
    });

    test('two members confirm the same newcomer at the same time: harmless, every app version agrees', () async {
      await join(p1);
      await bk.put('keys', p1, {'e': 2, 'to': [a.id, old.id, p1.id]});
      await join(p2);
      await confirm(a, p2);
      await confirm(p1, p2);
      final st = await bk.st;
      expect(st.rejected, isEmpty);
      expect(st.members.keys, containsAll([a.id, old.id, p1.id, p2.id]));
      expect(rosterPolicy(st).acts, isEmpty);
      expect(rosterPolicy(st, asOlderApps: true).suspect, isEmpty);
      expect(olderAppsConfirmDue(st, a.id), isEmpty);
    });

    test('two phones of one person: the second, added by the first before it was confirmed, is confirmed too', () async {
      await join(p1);
      await bk.put('keys', p1, {'e': 2, 'to': [a.id, old.id, p1.id]});
      await join(p2);
      // person 2 adds its own second phone (tied to it by `for`)
      await bk.put('add', p2, {...p5.keys, 'role': 'member', 'for': [p2.id]});
      var st = await bk.st;
      expect(rosterPolicy(st).acts, isEmpty);
      expect(rosterPolicy(st, asOlderApps: true).suspect.keys.toSet(), {p2.id, p5.id});
      expect(olderAppsConfirmDue(st, a.id).toSet(), {p2.id, p5.id});
      await confirm(a, p2);
      await confirm(a, p5);
      st = await bk.st;
      expect(rosterPolicy(st, asOlderApps: true).suspect, isEmpty);
      expect(st.members.keys.where((d) => d == p2.id || d == p5.id), hasLength(2), reason: 'each phone once');
    });

    test('nothing to confirm when no key came in between, for a join the current rules hold suspect, or by a suspect member', () async {
      await join(p1);
      await join(p2);
      expect(olderAppsConfirmDue(await bk.st, a.id), isEmpty);
      // a removal of someone else voids the link in every version: no confirmation clears that
      await bk.put('remove', a, {'dev': old.id});
      await join(p3);
      final st = await bk.st;
      expect(rosterPolicy(st).suspect[p3.id], SuspectReason.staleInvite);
      expect(olderAppsConfirmDue(st, a.id), isEmpty);
      expect(olderAppsConfirmDue(st, p3.id), isEmpty);
    });
  });
}
