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

    test('a join on a keyless invite after a newer key is listed, but suspect in the policy: the app hands it nothing', () async {
      await invite();
      await bk.put('keys', a, {'e': 2, 'to': [a.id, b.id]});
      await join(j1);
      final st = await bk.st;
      expect(handoverDue(st), [j1.id]);
      expect(rosterPolicy(st).isSuspect(j1.id), isTrue);
    });
  });
}
