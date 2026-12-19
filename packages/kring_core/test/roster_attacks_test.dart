// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Attacks on the roster ("kringboek");
// each test reproduces an attack that succeeded before the fix.
import 'dart:convert';
import 'dart:io';

import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';
const dA = '0190a1b2-0000-7000-8000-00000000000a';
const dB = '0190a1b2-0000-7000-8000-00000000000b';
const dC = '0190a1b2-0000-7000-8000-00000000000c';
const dW = '0190a1b2-0000-7000-8000-00000000000d';
const dEvil = '0190a1b2-0000-7000-8000-0000000000ee';

class Dev {
  Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final DeviceKeyPair box;
  String get sig => sign.pk;
  String get boxPk => b64urlEncode(box.publicKey);
  Map<String, Object?> get keys => {'dev': id, 'box': boxPk, 'sig': sig};
  static Future<Dev> make(String id) async => Dev(id, await SignKeyPair.generate(), await DeviceKeyPair.generate());
}

/// A growing book, verified after every entry.
class Book {
  Book({this.keys = const {}});
  final Map<int, List<int>> keys;
  var log = <RosterEntry>[];
  late RosterState st;

  Future<Book> init() async {
    st = await verifyRoster(circle, const []);
    return this;
  }

  Future<RosterEntry> put(String op, Dev by, Map<String, Object?> fields, {SignKeyPair? self, SignKeyPair? invite, DateTime? now}) async {
    final e = await rosterEntry(st, op, by.id, fields, signer: by.sign, self: self, invite: invite, now: now);
    log = [...log, e];
    st = await verifyRoster(circle, log, keys: keys);
    return e;
  }
}

Future<String> signedBox(Dev signer, Dev to, int epoch, List<int> key) =>
    sealKeyBox(recipientPk: to.box.publicKey, circle: circle, epoch: epoch, device: to.id, key: key);

void main() {
  late Dev a, b, c, w, evil;
  setUp(() async {
    a = await Dev.make(dA);
    b = await Dev.make(dB);
    c = await Dev.make(dC);
    w = await Dev.make(dW);
    evil = await Dev.make(dEvil);
  });

  Future<Book> created() async {
    final book = await Book().init();
    await book.put('create', a, {...a.keys, 'role': 'admin'});
    return book;
  }

  group('new member via invite, server swaps the book on the second fetch', () {
    test('a forged book without the trusted invite entry yields no members and no trusted keys', () async {
      // the real book, as the invitee saw it on the first fetch
      final real = await created();
      final inv = await SignKeyPair.generate();
      final invite = await real.put('invite', a, {'ipk': inv.pk, 'uses': 5});
      final trustedHead = await invite.hash();

      // the server serves its own book instead (own create + invite with the public ipk)
      final fake = await Book().init();
      await fake.put('create', evil, {...evil.keys, 'role': 'admin'});
      await fake.put('invite', evil, {'ipk': inv.pk, 'uses': 5});
      await fake.put('add', c, {...c.keys, 'role': 'member', 'inv': inv.pk}, self: c.sign, invite: inv);

      final st = await verifyRoster(circle, fake.log, trustedHead: trustedHead);
      expect(st.members, isEmpty);
      expect(st.anchorMissing, isTrue);
      final key = newCircleKey();
      final box = await signedBox(evil, c, 99, key);
      final sig = await signKeyBox(evil.sign, circle, 99, c.id, box);
      expect(await keyBoxTrusted(st, circle, 99, c.id, box, by: evil.id, sig: sig), isFalse, reason: 'server key (epoch 99) accepted by invitee');
    });

    test('the genuine book still verifies with the trusted head', () async {
      final real = await created();
      final inv = await SignKeyPair.generate();
      final invite = await real.put('invite', a, {'ipk': inv.pk, 'uses': 5});
      await real.put('add', c, {...c.keys, 'role': 'member', 'inv': inv.pk}, self: c.sign, invite: inv);
      final st = await verifyRoster(circle, real.log, trustedHead: await invite.hash());
      expect(st.ok, isTrue, reason: st.problems.join());
      expect(st.anchorMissing, isFalse);
      expect(st.members.keys, containsAll([a.id, c.id]));
    });
  });

  group('old circles that began with enroll', () {
    late Book book;
    final k1 = newCircleKey(), k2 = newCircleKey();
    setUp(() async {
      book = await Book(keys: {1: k1, 2: k2}).init();
      await book.put('enroll', a, await enrollFields(circle, a.id, a.boxPk, a.sig, 1, k1));
      await book.put('enroll', b, await enrollFields(circle, b.id, b.boxPk, b.sig, 1, k1));
    });

    test('an unverified enrolment with epoch 1,000,000 does not block a real key rotation', () async {
      await book.put('enroll', evil, {...evil.keys, 'e': 1000000, 'mac': 'x'});
      expect(book.st.members[evil.id]?.verified, isNot(isTrue));
      await book.put('keys', a, {'e': 2, 'to': [a.id, b.id]});
      expect(book.st.ok, isTrue, reason: book.st.problems.join());
      expect(book.st.epoch, 2);
    });

    test('an unverified device cannot remove an admin', () async {
      await book.put('enroll', evil, {...evil.keys, 'e': 1000000, 'mac': 'x'});
      await book.put('remove', evil, {'dev': a.id});
      expect(book.st.members.containsKey(a.id), isTrue);
      // the chain continues: an honest entry after it is accepted
      await book.put('keys', a, {'e': 2, 'to': [a.id, b.id]});
      expect(book.st.epoch, 2);
    });

    test('a signed seal closes enrolment for good', () async {
      await book.put('confirm', a, {...a.keys, 'seal': true});
      expect(book.st.enrollOpen, isFalse);
      await book.put('enroll', evil, await enrollFields(circle, evil.id, evil.boxPk, evil.sig, 1, k1));
      expect(book.st.members.containsKey(evil.id), isFalse);
    });

    test('a seal by an unverified device is ignored', () async {
      await book.put('enroll', evil, {...evil.keys, 'e': 1, 'mac': 'x'});
      final blind = await verifyRoster(circle, book.log); // a verifier without key 1
      expect(blind.members[evil.id]?.verified, isFalse);
      await book.put('confirm', evil, {...evil.keys, 'seal': true});
      final st = await verifyRoster(circle, book.log);
      expect(st.enrollOpen, isTrue);
    });
  });

  group('a removed member keeps reading', () {
    late Book book;
    setUp(() async {
      book = await created();
      await book.put('add', a, {...b.keys, 'role': 'member'});
      await book.put('add', a, {...c.keys, 'role': 'member'});
      await book.put('keys', a, {'e': 2, 'to': [a.id, b.id, c.id]});
      await book.put('remove', a, {'dev': b.id});
    });

    test('key boxes from the removed member for later epochs are rejected', () async {
      for (final e in [3, 99]) {
        final box = await signedBox(b, c, e, newCircleKey());
        expect(await keyBoxTrusted(book.st, circle, e, c.id, box, by: b.id, sig: await signKeyBox(b.sign, circle, e, c.id, box)), isFalse, reason: 'epoch $e');
      }
    });

    test('for an epoch another member distributed, only that member counts', () async {
      final box = await signedBox(b, c, 2, newCircleKey());
      expect(await keyBoxTrusted(book.st, circle, 2, c.id, box, by: b.id, sig: await signKeyBox(b.sign, circle, 2, c.id, box)), isFalse);
      final real = await signedBox(a, c, 2, newCircleKey());
      expect(await keyBoxTrusted(book.st, circle, 2, c.id, real, by: a.id, sig: await signKeyBox(a.sign, circle, 2, c.id, real)), isTrue);
    });

    test('a removal leaves a rekey pending until the next keys entry', () async {
      expect(book.st.rekeyPending, isTrue);
      await book.put('keys', a, {'e': 3, 'to': [a.id, c.id]});
      expect(book.st.rekeyPending, isFalse);
    });

    test('a key the removed member handed out while still a member stays valid', () async {
      final book2 = await created();
      await book2.put('add', a, {...b.keys, 'role': 'member'});
      await book2.put('add', a, {...c.keys, 'role': 'member'});
      await book2.put('keys', b, {'e': 2, 'to': [a.id, b.id, c.id]});
      await book2.put('remove', a, {'dev': b.id});
      final box = await signedBox(b, c, 2, newCircleKey());
      expect(await keyBoxTrusted(book2.st, circle, 2, c.id, box, by: b.id, sig: await signKeyBox(b.sign, circle, 2, c.id, box)), isTrue);
    });
  });

  group('roles', () {
    test('an invitee who declares itself admin counts as a member', () async {
      final book = await created();
      final inv = await SignKeyPair.generate();
      await book.put('invite', a, {'ipk': inv.pk, 'uses': 1});
      await book.put('add', c, {...c.keys, 'role': 'admin', 'inv': inv.pk}, self: c.sign, invite: inv);
      expect(book.st.ok, isTrue);
      expect(book.st.members[c.id]!.role, 'member');
    });

    test('the role in a new invite entry is enforced on the add', () async {
      final book = await created();
      final inv = await SignKeyPair.generate();
      await book.put('invite', a, {'ipk': inv.pk, 'uses': 1, 'role': 'child'});
      await book.put('add', c, {...c.keys, 'role': 'member', 'inv': inv.pk}, self: c.sign, invite: inv);
      expect(book.st.ok, isTrue);
      expect(book.st.members[c.id]!.role, 'child');
    });

    test('a watch cannot remove or confirm someone else', () async {
      final book = await created();
      await book.put('add', a, {...b.keys, 'role': 'member'});
      await book.put('add', a, {...w.keys, 'role': watchRole, 'of': a.id});
      await book.put('remove', w, {'dev': b.id});
      expect(book.st.members.containsKey(b.id), isTrue);
      // the chain is not broken by the ignored entry
      await book.put('add', a, {...c.keys, 'role': 'member'});
      expect(book.st.members.containsKey(c.id), isTrue);
      expect(book.st.ok, isTrue, reason: book.st.problems.join());
    });
  });

  group('strict field types and invite expiry', () {
    test('an entry number written as 1.0 is rejected and cannot slip past the trusted head', () async {
      final book = await created();
      final inv = await SignKeyPair.generate();
      final invite = await book.put('invite', a, {'ipk': inv.pk, 'uses': 1});
      final h0 = await book.log.first.hash();
      final body = '{"v":1,"c":"$circle","n":1.0,"prev":"$h0","t":1,"op":"add","by":"${a.id}","dev":"${evil.id}","box":"${evil.boxPk}","sig":"${evil.sig}"}';
      final forged = RosterEntry(body, {'by': await a.sign.sign(utf8.encode('kring-roster1|$body'))});
      final st = await verifyRoster(circle, [book.log.first, forged, invite], trustedHead: await invite.hash());
      expect(st.members.containsKey(evil.id), isFalse);
      final st2 = await verifyRoster(circle, [book.log.first, forged]);
      expect(st2.members.containsKey(evil.id), isFalse);
    });

    test('a back-dated join on an expired new-style invite is rejected', () async {
      final t0 = DateTime.utc(2026, 12, 1);
      final book = await Book().init();
      await book.put('create', a, {...a.keys, 'role': 'admin'}, now: t0);
      final inv = await SignKeyPair.generate();
      await book.put('invite', a, {'ipk': inv.pk, 'uses': 2, 'role': 'member', 'exp': t0.add(const Duration(hours: 72)).millisecondsSinceEpoch}, now: t0);
      // an entry a week later; then the link is used with a pre-expiry timestamp
      await book.put('add', a, {...b.keys, 'role': 'member'}, now: t0.add(const Duration(days: 7)));
      await book.put('add', c, {...c.keys, 'role': 'member', 'inv': inv.pk}, self: c.sign, invite: inv, now: t0.add(const Duration(hours: 1)));
      expect(book.st.members.containsKey(c.id), isFalse);
    });
  });

  group('new phone via the number', () {
    test('a new phone cannot confirm itself', () async {
      final t0 = DateTime.utc(2026, 12, 1);
      final book = await Book().init();
      await book.put('create', a, {...a.keys, 'role': 'admin'}, now: t0);
      await book.put('add', a, {...evil.keys, 'role': 'member', 'via': 'phone'}, now: t0);
      await book.put('confirm', evil, {...evil.keys}, now: t0);
      expect(rosterProven(book.st, evil.id, now: t0.add(const Duration(hours: 1))), isFalse);
    });
  });

  group('anchoring a roster on a fresh or reinstalled device', () {
    test('a forged roster is not anchored; one with an entry signed by this device is', () async {
      final real = await created();
      await real.put('add', a, {...b.keys, 'role': 'member'});
      final fake = await Book().init();
      await fake.put('create', evil, {...evil.keys, 'role': 'admin'});
      await fake.put('add', evil, {...a.keys, 'role': 'member'}); // the server even lists A with A's public keys
      expect(await rosterAnchored(fake.st, device: a.id, sigPk: a.sig), isFalse);
      expect(await rosterAnchored(real.st, device: a.id, sigPk: a.sig), isTrue);
      // B was added by A: B itself signed nothing, so B needs a link, a QR or a key commitment
      expect(await rosterAnchored(real.st, device: b.id, sigPk: b.sig), isFalse);
      expect(await rosterAnchored(real.st, device: b.id, sigPk: b.sig, trustedHead: real.st.head), isTrue);
    });

    test('a key anchor made with a genuine key anchors the roster; the readable commitment or a server key does not', () async {
      final book = await created();
      await book.put('add', a, {...b.keys, 'role': 'member'});
      final k2 = newCircleKey();
      await book.put('keys', a, {'e': 2, 'to': [a.id, b.id], 'kc': await keyCommitment(circle, 2, k2), 'ka': await keyAnchors(book.st, a.id, 2, {2: k2})});
      expect(await commitmentAnchor(book.st, {2: k2}), book.st.head);
      expect(await commitmentAnchor(book.st, {2: newCircleKey()}), isNull);
      expect(await commitmentAnchor(book.st, {3: k2}), isNull);
      // the commitment alone is a hash anyone can copy (see key_final_check_test.dart)
      final old = await created();
      await old.put('keys', a, {'e': 2, 'to': [a.id], 'kc': await keyCommitment(circle, 2, k2)});
      expect(await commitmentAnchor(old.st, {2: k2}), isNull);
    });

    test('nothing is trusted from a state whose anchor is missing', () async {
      final book = await created();
      final st = await verifyRoster(circle, book.log, trustedHead: 'not-in-this-book');
      expect(st.anchorMissing, isTrue);
      expect(st.members, isEmpty);
      expect(st.hashes, isEmpty);
      expect(await rosterAnchored(st, device: a.id, sigPk: a.sig), isFalse);
    });
  });

  group('message signatures and encodings', () {
    final key = List<int>.filled(32, 7);
    final open = CircleCipher(key);
    Future<Envelope> raw(Map<String, Object?> payload) => CircleCipher(key).seal(circle: circle, sender: a.id, seq: 1, type: 'status', payload: payload);

    test('a signature field that is not exactly the signature tail is a forgery, not "unsigned"', () async {
      for (final p in <Map<String, Object?>>[
        {'t': 1, '_s': 'x'},
        {'t': 1, '_s': null},
        {'_s': 'A' * 86, 't': 1},
        {'t': 1, '_s': 'A' * 85},
      ]) {
        expect((await open.openChecked(await raw(p), a.sig)).proof, SenderProof.invalid, reason: '$p');
        expect((await open.openChecked(await raw(p), null)).proof, SenderProof.invalid, reason: '$p');
      }
      expect((await open.openChecked(await raw({'t': 1}), a.sig)).proof, SenderProof.unsigned);
    });

    test('base64url decoding is strict and canonical', () {
      expect(b64urlDecode('AQID'), [1, 2, 3]);
      expect(b64urlDecode(''), isEmpty);
      for (final bad in ['AQ==', 'AQ+D', 'AQ/D', 'A', 'AR', 'AQI=', ' AQID', 'AQ\nID']) {
        expect(() => b64urlDecode(bad), throwsFormatException, reason: bad);
      }
      // 'AR' decodes to [1] with stray low bits; the canonical form is 'AQ'
      expect(b64urlDecode('AQ'), [1]);
    });

    test('envelope numbers must be integers', () {
      final j = {'id': 'x', 'circle': circle, 'sender': a.id, 'epoch': 1.0, 'seq': 1, 'type': 'status', 'body': ''};
      expect(() => Envelope.fromJson(j), throwsA(isA<TypeError>()));
    });
  });

  group('regression: books written by older code stay valid', () {
    final fixtures = jsonDecode(File('test/fixtures/roster_books_v1.json').readAsStringSync()) as Map<String, dynamic>;
    for (final name in fixtures.keys) {
      test('fixture "$name" verifies with the same head, code, epoch and members', () async {
        final f = fixtures[name] as Map<String, dynamic>;
        final entries = [for (final e in f['entries'] as List) RosterEntry.fromJson((e as Map).cast<String, Object?>())];
        final keys = {for (final e in ((f['keys'] as Map?) ?? const {}).entries) int.parse(e.key as String): b64urlDecode(e.value as String)};
        final st = await verifyRoster(circle, entries, keys: keys);
        expect(st.ok, isTrue, reason: st.problems.join());
        expect(st.head, f['head']);
        expect(await st.code(), f['code']);
        expect(st.epoch, f['epoch']);
        expect(st.members.keys.toSet(), (f['members'] as Map).keys.toSet());
        for (final e in (f['members'] as Map).entries) {
          expect(st.members[e.key]!.verified, (e.value as Map)['verified'], reason: e.key as String);
        }
        // a new member who got the head from an invite link sees the same book
        final viaLink = await verifyRoster(circle, entries, trustedHead: f['head'] as String);
        expect(viaLink.ok, isTrue, reason: viaLink.problems.join());
        expect(viaLink.head, f['head']);
      });
    }
  });
}
