// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Final check of the key rules. Each attack test here succeeded as an attack before its fix:
// - Anchoring: the server copies the readable key commitment (`kc`) of the genuine roster into a roster of its own; a
//   device that holds the genuine key but no roster of its own (reinstall with a backup) took that roster as anchored.
// - Phone join: a phone admitted via the number proved itself: by rejoining on its own invite, or by admitting an
//   accomplice "via the number" with a time in the past.
// - SealedFor: a member put someone else's sealed part into its own batch.
import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart' show SecretBoxAuthenticationError;
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a91';

class Dev {
  Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final DeviceKeyPair box;
  Map<String, Object?> get keys => {'dev': id, 'box': b64urlEncode(box.publicKey), 'sig': sign.pk};
  static Future<Dev> make(String id) async => Dev(id, await SignKeyPair.generate(), await DeviceKeyPair.generate());
}

class Book {
  var log = <RosterEntry>[];
  late RosterState st;

  Future<Book> init() async {
    st = await verifyRoster(circle, const []);
    return this;
  }

  Future<RosterEntry> put(String op, Dev by, Map<String, Object?> f, {DateTime? when, SignKeyPair? self, SignKeyPair? invite}) async {
    final e = await rosterEntry(st, op, by.id, f, signer: by.sign, self: self, invite: invite, now: when);
    log = [...log, e];
    st = await verifyRoster(circle, log);
    expect(st.ok, isTrue, reason: st.problems.join());
    return e;
  }
}

void main() {
  late Dev a, victim, x, y, evil;
  setUp(() async {
    a = await Dev.make('0190a1b2-0000-7000-8000-00000000000a');
    victim = await Dev.make('0190a1b2-0000-7000-8000-00000000000b');
    x = await Dev.make('0190a1b2-0000-7000-8000-0000000000e1');
    y = await Dev.make('0190a1b2-0000-7000-8000-0000000000e2');
    evil = await Dev.make('0190a1b2-0000-7000-8000-0000000000ee');
  });

  group('the key commitment is readable, so it anchors nothing', () {
    test('a roster forged by the server with the copied commitment is not anchored and its key box is not trusted', () async {
      final k2 = newCircleKey();
      // the genuine circle: a founded it and added the victim, who never wrote an entry itself
      final real = await Book().init();
      await real.put('create', a, {...a.keys, 'role': 'admin'});
      await real.put('add', a, {...victim.keys, 'role': 'member'});
      await real.put('keys', a, {'e': 2, 'to': [a.id, victim.id], 'kc': await keyCommitment(circle, 2, k2)});
      // the server's own roster: every field is public, the commitment included
      final fake = await Book().init();
      await fake.put('create', evil, {...evil.keys, 'role': 'admin'});
      await fake.put('add', evil, {...victim.keys, 'role': 'member'});
      await fake.put('keys', evil, {'e': 2, 'to': [evil.id, victim.id], 'kc': real.st.keyEntries[2]!.kc});
      // the victim reinstalled: it holds the genuine key (backup) and no roster
      final anchored =
          await rosterAnchored(fake.st, device: victim.id, sigPk: victim.sign.pk) || await commitmentAnchor(fake.st, {2: k2}) != null;
      expect(anchored, isFalse, reason: 'the forged roster counts as anchored');
      final box = await sealKeyBox(recipientPk: victim.box.publicKey, circle: circle, epoch: 3, device: victim.id, key: newCircleKey());
      final sig = await signKeyBox(evil.sign, circle, 3, victim.id, box);
      expect(anchored && await keyBoxTrusted(fake.st, circle, 3, victim.id, box, by: evil.id, sig: sig, localEpoch: 2), isFalse,
          reason: 'the server\'s key for epoch 3 is accepted: it reads along');
    });

    /// A rotation as the app writes it: commitment plus key anchors under the new and the previous key.
    Future<RosterEntry> rotate(Book book, Dev by, int e, List<int> key, {Map<int, List<int>> held = const {}, List<Dev>? to}) async => book.put('keys', by, {
          'e': e,
          'to': [for (final d in to ?? [a, victim]) d.id],
          'kc': await keyCommitment(circle, e, key),
          'ka': await keyAnchors(book.st, by.id, e, {...held, e: key}),
        });

    Future<Book> genuine() async {
      final real = await Book().init();
      await real.put('create', a, {...a.keys, 'role': 'admin'});
      await real.put('add', a, {...victim.keys, 'role': 'member'});
      return real;
    }

    test('reinstall with the newest key: the key anchor of that rotation anchors the genuine roster', () async {
      final k1 = newCircleKey(), k2 = newCircleKey();
      final real = await genuine();
      final entry = await rotate(real, a, 2, k2, held: {1: k1});
      await real.put('add', a, {...x.keys, 'role': 'member'});
      expect(await commitmentAnchor(real.st, {2: k2}), await entry.hash());
      expect(await commitmentAnchor(real.st, {2: newCircleKey()}), isNull);
      expect(await commitmentAnchor(real.st, const {}), isNull);
    });

    test('reinstall with the previous key (the rotation came while the phone was gone): it anchors and takes the new key', () async {
      final k1 = newCircleKey(), k2 = newCircleKey();
      final real = await genuine();
      final entry = await rotate(real, a, 2, k2, held: {1: k1});
      expect(await commitmentAnchor(real.st, {1: k1}), await entry.hash());
      final box = await sealKeyBox(recipientPk: victim.box.publicKey, circle: circle, epoch: 2, device: victim.id, key: k2);
      expect(await keyBoxTrusted(real.st, circle, 2, victim.id, box, by: a.id, sig: await signKeyBox(a.sign, circle, 2, victim.id, box), localEpoch: 1), isTrue);
    });

    test('the server copies the genuine key anchors into its own roster: no anchor, wherever it puts them', () async {
      final k1 = newCircleKey(), k2 = newCircleKey();
      final real = await genuine();
      final entry = await rotate(real, a, 2, k2, held: {1: k1});
      final ka = entry.b['ka'];
      // same position, same author id, same epoch: only the entries before it differ
      for (final by in [evil, a]) {
        final fake = await Book().init();
        final forger = Dev(by.id, evil.sign, evil.box);
        await fake.put('create', forger, {...forger.keys, 'role': 'admin'});
        await fake.put('add', forger, {...victim.keys, 'role': 'member'});
        await fake.put('keys', forger, {'e': 2, 'to': [forger.id, victim.id], 'kc': entry.b['kc'], 'ka': ka});
        expect(fake.st.keyEntries[2]!.n, entry.n, reason: 'setup: same place in the chain');
        expect(await commitmentAnchor(fake.st, {1: k1, 2: k2}), isNull, reason: 'copied anchors accepted (author ${by.id})');
      }
    });

    test('a genuine anchor does not cover what the server appends after it', () async {
      final k2 = newCircleKey();
      final real = await genuine();
      final entry = await rotate(real, a, 2, k2);
      // the genuine roster up to the anchor, then a `keys` entry the server signs itself
      final forged = await rosterEntry(real.st, 'keys', evil.id, {'e': 3, 'to': [evil.id, victim.id]}, signer: evil.sign);
      final st = await verifyRoster(circle, [...real.log, forged], trustedHead: await commitmentAnchor(real.st, {2: k2}));
      expect(st.head, await entry.hash());
      expect(st.keyEntries.containsKey(3), isFalse);
      final box = await sealKeyBox(recipientPk: victim.box.publicKey, circle: circle, epoch: 3, device: victim.id, key: newCircleKey());
      expect(await keyBoxTrusted(st, circle, 3, victim.id, box, by: evil.id, sig: await signKeyBox(evil.sign, circle, 3, victim.id, box), localEpoch: 2), isFalse);
    });

    test('a rotation by an older app (commitment only) anchors nothing; the next one by a current app does', () async {
      final k2 = newCircleKey(), k3 = newCircleKey();
      final real = await genuine();
      await real.put('keys', a, {'e': 2, 'to': [a.id, victim.id], 'kc': await keyCommitment(circle, 2, k2)});
      expect(await commitmentAnchor(real.st, {2: k2}), isNull);
      final entry = await rotate(real, a, 3, k3, held: {2: k2});
      expect(await commitmentAnchor(real.st, {2: k2}), await entry.hash());
    });

    test('older verifiers ignore the field: the same roster, members and epoch with or without it', () async {
      final k2 = newCircleKey();
      final real = await genuine();
      await rotate(real, a, 2, k2);
      expect(real.st.ok, isTrue);
      expect(real.st.epoch, 2);
      expect(real.st.keyEntries[2]!.kc, await keyCommitment(circle, 2, k2));
      expect(real.st.members.keys, [a.id, victim.id]);
    });

    test('a malformed anchor field is no anchor and breaks nothing', () async {
      final k2 = newCircleKey();
      for (final ka in <Object?>[null, 'x', 7, ['a', 'b'], {'2': 7}, {'2': null}, {'2': {'x': 1}}, {'x': 'y'}, <String, Object?>{}]) {
        final real = await genuine();
        await real.put('keys', a, {'e': 2, 'to': [a.id, victim.id], 'kc': await keyCommitment(circle, 2, k2), 'ka': ka});
        expect(real.st.epoch, 2, reason: '$ka');
        expect(await commitmentAnchor(real.st, {2: k2, 0: k2, 1: k2}), isNull, reason: '$ka');
      }
    });

    test('the shared roster fixtures (books written before this fix) verify unchanged', () async {
      final v1 = jsonDecode(File('test/fixtures/roster_books_v1.json').readAsStringSync()) as Map<String, dynamic>;
      for (final f in v1.values.cast<Map<String, dynamic>>()) {
        final entries = [for (final e in f['entries'] as List) RosterEntry.fromJson((e as Map).cast<String, Object?>())];
        final keys = {for (final e in ((f['keys'] as Map?) ?? const {}).entries) int.parse(e.key as String): b64urlDecode(e.value as String)};
        final st = await verifyRoster('0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b', entries, keys: keys);
        expect(st.head, f['head']);
        // no book from before the fix carries a key anchor, so none anchors by a held key alone
        expect(await commitmentAnchor(st, keys), isNull);
      }
    });
  });

  group('a phone admitted via the number cannot prove itself', () {
    final t0 = DateTime(2026, 12, 15, 10);
    final at = t0.add(const Duration(hours: 1));
    final soon = at.add(const Duration(minutes: 5));
    final dayLater = at.add(const Duration(hours: 25));
    late Book book;

    Future<void> put(String op, Dev by, Map<String, Object?> f, {DateTime? when, SignKeyPair? self, SignKeyPair? invite}) =>
        book.put(op, by, f, when: when ?? at, self: self, invite: invite);

    Future<SignKeyPair> inviteBy(Dev d) async {
      final ik = await SignKeyPair.generate();
      await put('invite', d, {'ipk': ik.pk, 'uses': 3, 'role': 'member', 'exp': at.add(const Duration(hours: 48)).millisecondsSinceEpoch});
      return ik;
    }

    Future<void> joinOn(SignKeyPair ik, Dev d, {DateTime? when}) =>
        put('add', d, {...d.keys, 'role': 'member', 'inv': ik.pk}, self: d.sign, invite: ik, when: when);

    setUp(() async {
      book = await Book().init();
      await put('create', a, {...a.keys, 'role': 'admin'}, when: t0);
      await put('add', a, {...victim.keys, 'role': 'member'}, when: t0);
      // SIM swap: x comes in as the victim's new phone
      await put('add', a, {...x.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]});
      expect(rosterProven(book.st, x.id, now: soon), isFalse);
    });

    test('it leaves and rejoins on its own invite: still unproven, and listed', () async {
      final ik = await inviteBy(x);
      await put('remove', x, {'dev': x.id});
      await joinOn(ik, x);
      expect(book.st.members.containsKey(x.id), isTrue, reason: 'setup: the roster itself allows this');
      expect(rosterProven(book.st, x.id, now: soon), isFalse, reason: 'proven through its own invite');
      expect(recentPhoneJoins(book.st, now: soon).map((j) => j.device), [x.id]);
    });

    test('removed with "this wasn\'t me", it rejoins on its own invite: never proven by time', () async {
      final ik = await inviteBy(x);
      await put('remove', victim, {'dev': x.id});
      await joinOn(ik, x);
      expect(rosterProven(book.st, x.id, now: soon), isFalse);
      expect(rosterProven(book.st, x.id, now: dayLater), isFalse, reason: 'the day counts although it was removed in between');
    });

    test('it admits an accomplice "via the number" with a time in the past: not proven', () async {
      await put('add', x, {...y.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]}, when: at.subtract(const Duration(days: 2)));
      expect(rosterProven(book.st, y.id, now: soon), isFalse, reason: 'a back-dated admission by an unproven phone is proven at once');
    });

    test('removed, it rejoins on the invite of a device it brought in: neither is ever proven by time', () async {
      await put('add', x, {...y.keys, 'role': 'member'});
      final ik = await inviteBy(y);
      await put('remove', victim, {'dev': x.id});
      await joinOn(ik, x);
      for (final d in [x, y]) {
        expect(rosterProven(book.st, d.id, now: dayLater), isFalse, reason: d.id);
        expect(phoneJoinOf(book.st, d.id)!.needsConfirm, isTrue, reason: d.id);
      }
    });

    test('removed, it is admitted "via the number" again by a device it brought in: no fresh day', () async {
      await put('add', x, {...y.keys, 'role': 'member'});
      await put('remove', victim, {'dev': x.id});
      await put('add', y, {...x.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]}, when: at.subtract(const Duration(days: 2)));
      for (final d in [x, y]) {
        expect(rosterProven(book.st, d.id, now: dayLater), isFalse, reason: d.id);
      }
    });

    test('the accomplice it admitted "via the number" is not proven once the phone itself is removed', () async {
      await put('add', x, {...y.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]});
      await put('remove', victim, {'dev': x.id});
      expect(rosterProven(book.st, y.id, now: dayLater), isFalse);
      expect(recentPhoneJoins(book.st, now: soon).map((j) => j.device), [y.id], reason: 'still shown to the circle');
    });

    test('a device brought in by that accomplice is not proven either once the phone is removed', () async {
      final z = await Dev.make('0190a1b2-0000-7000-8000-0000000000e3');
      await put('add', x, {...y.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]});
      await put('add', y, {...z.keys, 'role': 'member'});
      await put('remove', victim, {'dev': x.id});
      for (final d in [y, z]) {
        expect(rosterProven(book.st, d.id, now: dayLater), isFalse, reason: d.id);
      }
      // "this was me" for the accomplice's phone proves it and what it brought in
      await put('confirm', a, y.keys);
      for (final d in [y, z]) {
        expect(rosterProven(book.st, d.id, now: soon), isTrue, reason: d.id);
      }
    });

    test('nothing it writes makes it vouch: its confirm of another phone via the number does not count', () async {
      final ik = await inviteBy(x);
      await put('remove', x, {'dev': x.id});
      await joinOn(ik, x);
      await put('add', a, {...y.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]});
      await put('confirm', x, y.keys);
      expect(rosterProven(book.st, y.id, now: soon), isFalse);
    });

    test('removed and admitted via the number anew: the devices it brought in wait on the new day', () async {
      await put('add', x, {...y.keys, 'role': 'member'});
      await put('remove', victim, {'dev': x.id});
      final again = at.add(const Duration(hours: 20));
      await put('add', a, {...x.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]}, when: again);
      expect(rosterProven(book.st, y.id, now: dayLater), isFalse, reason: 'proven on the day of the admission the victim refused');
      expect(rosterProven(book.st, y.id, now: again.add(const Duration(hours: 25))), isTrue);
    });

    // ---- what stays as it was for honest circles

    test('"this was me" still proves it at once, also after it came back on its own invite', () async {
      final ik = await inviteBy(x);
      await put('remove', x, {'dev': x.id});
      await joinOn(ik, x);
      await put('confirm', victim, x.keys);
      expect(rosterProven(book.st, x.id, now: soon), isTrue);
      expect(recentPhoneJoins(book.st, now: soon), isEmpty);
    });

    test('re-added by a member that vouches after its own rejoin: proven', () async {
      final ik = await inviteBy(x);
      await put('remove', x, {'dev': x.id});
      await joinOn(ik, x);
      await put('remove', a, {'dev': x.id});
      await put('add', a, {...x.keys, 'role': 'member'});
      expect(phoneJoinOf(book.st, x.id), isNull);
    });

    test('a confirmed phone, or a member that never came via the number, may rejoin on its own invite', () async {
      await put('confirm', victim, x.keys);
      for (final d in [x, victim]) {
        final ik = await inviteBy(d);
        await put('remove', d, {'dev': d.id});
        await joinOn(ik, d);
        expect(phoneJoinOf(book.st, d.id), isNull, reason: d.id);
      }
    });

    test('two honest new phones on one day (the first one\'s app admits the second): each has its own day and its own confirm', () async {
      final t2 = at.add(const Duration(hours: 2));
      await put('add', x, {...y.keys, 'role': 'member', 'via': 'phone', 'for': [a.id]}, when: t2);
      final j = phoneJoinOf(book.st, y.id)!;
      expect((j.through, j.by, j.at, j.needsConfirm), (null, x.id, t2, false));
      expect(rosterProven(book.st, y.id, now: dayLater), isFalse);
      expect(rosterProven(book.st, y.id, now: t2.add(const Duration(hours: 25))), isTrue);
      // a confirm of the first phone says nothing about the second (another person's phone)
      await put('confirm', victim, x.keys);
      expect(rosterProven(book.st, x.id, now: soon), isTrue);
      expect(rosterProven(book.st, y.id, now: soon), isFalse);
      await put('confirm', a, y.keys);
      expect(rosterProven(book.st, y.id, now: soon), isTrue);
    });

    test('a joiner on the invite of a phone that has been confirmed since is proven', () async {
      final ik = await inviteBy(x);
      await put('confirm', victim, x.keys);
      await joinOn(ik, y);
      expect(phoneJoinOf(book.st, y.id), isNull);
    });
  });

  group('SealedFor: the inner envelope must match the outer one', () {
    const me = 'me', mallory = 'mallory';
    late DeviceKeyPair ann;
    late Map<String, Object?> sealed;
    setUp(() async {
      ann = await DeviceKeyPair.generate();
      final inner = LocBatch(points: [LocPoint(t: DateTime.utc(2026, 12, 1, 9), lat: 52.1, lng: 5.1, acc: 8)]).toJson();
      sealed = await SealedFor.seal(circle: circle, sender: me, epoch: 3, recipients: {'ann': b64urlEncode(ann.publicKey)}, inner: inner);
    });

    Future<Map<String, Object?>?> open({String sender = me, int epoch = 3, String c = circle}) =>
        SealedFor.open({SealedFor.field: sealed}, me: ann, device: 'ann', circle: c, sender: sender, epoch: epoch);

    test('opens for the sender and epoch it was sealed with', () async {
      expect(LocBatch.fromJson((await open())!).points.single.lat, 52.1);
    });

    test('someone else\'s sealed part inside another member\'s batch is not shown as that member\'s location', () async {
      expect(await open(sender: mallory), isNull, reason: 'the hidden location of "me" is attributed to mallory');
    });

    test('another epoch or circle does not open', () async {
      expect(await open(epoch: 4), isNull);
      expect(await open(c: 'other'), isNull);
    });

    test('an inner envelope of another type does not open', () async {
      final key = newCircleKey();
      final env = await CircleCipher(key, epoch: 3).seal(circle: circle, sender: me, seq: 0, type: EnvelopeType.status, payload: {'t': 1});
      final w = {
        'k': {'ann': await sealKeyBox(recipientPk: ann.publicKey, circle: circle, epoch: 3, device: 'ann', key: key)},
        'e': env.toJson(),
      };
      expect(await SealedFor.open({SealedFor.field: w}, me: ann, device: 'ann', circle: circle, sender: me, epoch: 3), isNull);
    });
  });

  group('pairing package', () {
    test('a truncated package is a FormatException, not a RangeError', () async {
      final code = PairingCode('pair_test_1234', newCircleKey());
      final blob = await sealPairing(code, {'circle': 'x'});
      expect(await openPairing(code, blob), {'circle': 'x'});
      for (final n in [0, 1, 23, 24, 39]) {
        await expectLater(openPairing(code, b64urlEncode(b64urlDecode(blob).sublist(0, n))), throwsFormatException, reason: '$n bytes');
      }
      await expectLater(openPairing(code, b64urlEncode(b64urlDecode(blob).sublist(0, 40))), throwsA(isA<SecretBoxAuthenticationError>()));
    });
  });
}
