// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Variants of older roster attacks (forged roster on a later fetch, old circles with enrolments) that must be rejected.
// Only API that already existed before the fixes, so the same file also runs against older code.
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '01a1c220-0000-7000-8000-0000000000c2';

class Dev {
  Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final DeviceKeyPair box;
  Map<String, Object?> get keys => {'dev': id, 'box': b64urlEncode(box.publicKey), 'sig': sign.pk};
  static Future<Dev> make(String id) async => Dev(id, await SignKeyPair.generate(), await DeviceKeyPair.generate());
}

class Book {
  Book({this.keys = const {}});
  final Map<int, List<int>> keys;
  var log = <RosterEntry>[];
  RosterState? st;
  Future<RosterEntry> put(String op, Dev by, Map<String, Object?> fields, {SignKeyPair? self, SignKeyPair? invite, DateTime? now}) async {
    st ??= await verifyRoster(circle, const [], keys: keys);
    final e = await rosterEntry(st!, op, by.id, fields, signer: by.sign, self: self, invite: invite, now: now);
    log = [...log, e];
    st = await verifyRoster(circle, log, keys: keys);
    return e;
  }
}

void main() {
  late Dev a, b, c, w, evil, joiner;
  setUp(() async {
    a = await Dev.make('01a1c511-0000-7000-8000-0000000000a1');
    b = await Dev.make('01a1c511-0000-7000-8000-0000000000b1');
    c = await Dev.make('01a1c511-0000-7000-8000-0000000000c1');
    w = await Dev.make('01a1c511-0000-7000-8000-0000000000d1');
    evil = await Dev.make('01a1c511-0000-7000-8000-0000000000e1');
    joiner = await Dev.make('01a1c511-0000-7000-8000-0000000000f1');
  });

  group('forged roster on the second fetch', () {
    test('a roster without the trusted head yields no members', () async {
      final real = Book();
      await real.put('create', a, {...a.keys, 'role': 'admin'});
      final ik = await SignKeyPair.generate();
      final inv = await real.put('invite', a, {'ipk': ik.pk, 'uses': 1, 'role': 'member'});
      final fake = Book();
      await fake.put('create', evil, {...evil.keys, 'role': 'admin'});
      await fake.put('invite', evil, {'ipk': ik.pk, 'uses': 1});
      final st = await verifyRoster(circle, fake.log, trustedHead: await inv.hash());
      expect(st.members, isEmpty);
    });

    test('variant: real chain with a fake start before it; only the chain to the trusted head counts', () async {
      final real = Book();
      await real.put('create', a, {...a.keys, 'role': 'admin'});
      final ik = await SignKeyPair.generate();
      final inv = await real.put('invite', a, {'ipk': ik.pk, 'uses': 1, 'role': 'member'});
      final fake = Book();
      await fake.put('create', evil, {...evil.keys, 'role': 'admin'});
      final st = await verifyRoster(circle, [...fake.log, ...real.log], trustedHead: await inv.hash());
      expect(st.members.keys, [a.id]);
    });

    test('variant: n as 0.0  does not slip past the trusted-head filter', () async {
      final real = Book();
      await real.put('create', a, {...a.keys, 'role': 'admin'});
      final ik = await SignKeyPair.generate();
      final inv = await real.put('invite', a, {'ipk': ik.pk, 'uses': 1, 'role': 'member'});
      final body = jsonEncode({'v': 1, 'c': circle, 'n': 0, 'prev': null, 't': 1, 'op': 'create', 'by': evil.id, ...evil.keys, 'role': 'admin'})
          .replaceFirst('"n":0', '"n":0.0');
      final forged = RosterEntry(body, {'by': await evil.sign.sign(utf8.encode('kring-roster1|$body'))});
      final st = await verifyRoster(circle, [forged, ...real.log], trustedHead: await inv.hash());
      expect(st.members.containsKey(evil.id), isFalse);
      expect(st.members.keys, [a.id]);
    });
  });

  group('old circle with enrollments', () {
    final k1 = List<int>.filled(32, 7);

    test('a server device with epoch 1,000,000 blocks no real key rotation and removes no one', () async {
      final book = Book(keys: {1: k1});
      await book.put('enroll', a, await enrollFields(circle, a.id, a.keys['box'] as String, a.sign.pk, 1, k1));
      await book.put('enroll', evil, {...evil.keys, 'e': 1000000, 'mac': 'AAAA'});
      await book.put('remove', evil, {'dev': a.id});
      await book.put('keys', a, {'e': 2, 'to': [a.id]});
      expect(book.st!.members.containsKey(a.id), isTrue, reason: 'unverified device removed a member');
      expect(book.st!.epoch, 2, reason: 'real key rotation blocked by epoch 1,000,000');
    });

    test('after a signed seal no one can enroll anymore', () async {
      final book = Book(keys: {1: k1});
      await book.put('enroll', a, await enrollFields(circle, a.id, a.keys['box'] as String, a.sign.pk, 1, k1));
      await book.put('confirm', a, {...a.keys, 'seal': true});
      await book.put('enroll', evil, {...evil.keys, 'e': 5, 'mac': 'AAAA'});
      expect(book.st!.members.containsKey(evil.id), isFalse);
    });
  });

  group('removed member', () {
    test('key boxes from a removed member for epochs 2, 3 and 99 are not trusted', () async {
      final book = Book();
      await book.put('create', a, {...a.keys, 'role': 'admin'});
      await book.put('add', a, {...b.keys, 'role': 'member'});
      await book.put('add', a, {...c.keys, 'role': 'member'});
      await book.put('keys', a, {'e': 2, 'to': [a.id, b.id, c.id]});
      await book.put('remove', a, {'dev': b.id});
      for (final e in [2, 3, 99]) {
        final box = await sealKeyBox(recipientPk: c.box.publicKey, circle: circle, epoch: e, device: c.id, key: newCircleKey());
        final sig = await signKeyBox(b.sign, circle, e, c.id, box);
        expect(await keyBoxTrusted(book.st!, circle, e, c.id, box, by: b.id, sig: sig), isFalse, reason: 'epoch $e from removed member');
      }
      // positive check: the author of the keys entry for epoch 2
      final box = await sealKeyBox(recipientPk: c.box.publicKey, circle: circle, epoch: 2, device: c.id, key: newCircleKey());
      expect(await keyBoxTrusted(book.st!, circle, 2, c.id, box, by: a.id, sig: await signKeyBox(a.sign, circle, 2, c.id, box)), isTrue);
      // a current member far ahead (epoch 50, no keys entry): not trusted
      final far = await sealKeyBox(recipientPk: c.box.publicKey, circle: circle, epoch: 50, device: c.id, key: newCircleKey());
      expect(await keyBoxTrusted(book.st!, circle, 50, c.id, far, by: a.id, sig: await signKeyBox(a.sign, circle, 50, c.id, far)), isFalse);
    });
  });

  group('roles and watches', () {
    test('joiner cannot make itself admin; a watch removes or confirms no one else', () async {
      final book = Book();
      await book.put('create', a, {...a.keys, 'role': 'admin'});
      await book.put('add', a, {...b.keys, 'role': 'member'});
      await book.put('add', a, {...w.keys, 'role': 'watch', 'of': a.id});
      final ik = await SignKeyPair.generate();
      await book.put('invite', a, {'ipk': ik.pk, 'uses': 1, 'role': 'member'});
      await book.put('add', joiner, {...joiner.keys, 'role': 'admin', 'inv': ik.pk}, self: joiner.sign, invite: ik);
      expect(book.st!.members[joiner.id]?.role, 'member');
      await book.put('remove', w, {'dev': b.id});
      expect(book.st!.members.containsKey(b.id), isTrue, reason: 'watch removed a member');
    });
  });

  group('invite expiry', () {
    test('a backdated join after later entries does not count', () async {
      final t0 = DateTime.utc(2026, 12, 1);
      final book = Book();
      await book.put('create', a, {...a.keys, 'role': 'admin'}, now: t0);
      final ik = await SignKeyPair.generate();
      await book.put('invite', a, {'ipk': ik.pk, 'uses': 1, 'exp': t0.add(const Duration(hours: 1)).millisecondsSinceEpoch, 'role': 'member'}, now: t0);
      await book.put('add', a, {...b.keys, 'role': 'member'}, now: t0.add(const Duration(days: 3)));
      await book.put('add', joiner, {...joiner.keys, 'role': 'member', 'inv': ik.pk},
          self: joiner.sign, invite: ik, now: t0.add(const Duration(minutes: 30)));
      expect(book.st!.members.containsKey(joiner.id), isFalse);
    });
  });

  group('message signatures, base64', () {
    Future<Envelope> raw(List<int> key, String json) async {
      final draft = Envelope(id: '01a1c511-0000-7000-8000-000000000099', circle: circle, sender: a.id, epoch: 1, seq: 1, type: 'status', body: Uint8List(0));
      final aead = Xchacha20.poly1305Aead();
      final box = await aead.encrypt(pad(utf8.encode(json)), secretKey: SecretKey(key), nonce: aead.newNonce(), aad: draft.aad);
      return Envelope(id: draft.id, circle: circle, sender: a.id, epoch: 1, seq: 1, type: 'status', body: Uint8List.fromList([...box.nonce, ...box.cipherText, ...box.mac.bytes]));
    }

    test('bad signature with whitespace or null is "forged", never "unsigned"', () async {
      final key = newCircleKey();
      final sig = await a.sign.sign(utf8.encode('x'));
      for (final json in ['{"t":1,"_s":"$sig" }', '{"t":1,"_s":null}', '{"_s":"$sig","t":1}']) {
        final r = await CircleCipher(key).openChecked(await raw(key, json), a.sign.pk);
        expect(r.proof, SenderProof.invalid, reason: json);
      }
    });

    test('non-canonical base64url is rejected', () {
      expect(() => b64urlDecode('AB'), throwsFormatException);
      expect(() => b64urlDecode('AA=='), throwsFormatException);
    });
  });
}
