// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Roster: a malicious server cannot add a device, hand out a circle key or forge the roster.
import 'dart:typed_data';

import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';
const dA = '0190a1b2-0000-7000-8000-00000000000a';
const dB = '0190a1b2-0000-7000-8000-00000000000b';
const dC = '0190a1b2-0000-7000-8000-00000000000c';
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

Future<(RosterState, List<RosterEntry>)> append(List<RosterEntry> log, RosterEntry e, {Map<int, List<int>> keys = const {}}) async {
  final next = [...log, e];
  return (await verifyRoster(circle, next, keys: keys), next);
}

void main() {
  late Dev a, b, c, evil;
  setUp(() async {
    a = await Dev.make(dA);
    b = await Dev.make(dB);
    c = await Dev.make(dC);
    evil = await Dev.make(dEvil);
  });

  Future<(RosterState, List<RosterEntry>)> created() async {
    final empty = await verifyRoster(circle, const []);
    final e = await rosterEntry(empty, 'create', a.id, {...a.keys, 'role': 'admin'}, signer: a.sign);
    return append(const [], e);
  }

  test('create, invite and add oneself with the invite key', () async {
    var (st, log) = await created();
    expect(st.ok, isTrue);
    final inv = await SignKeyPair.generate();
    (st, log) = await append(log, await rosterEntry(st, 'invite', a.id, {'ipk': inv.pk, 'uses': 5}, signer: a.sign));
    expect(st.ok, isTrue);
    // the link: seed of the invite key + short hash of the invite entry
    final link = Invite(circleId: circle, code: 'abc', key: Uint8List(32), inviteSeed: inv.seed, entryHash: entryShortHash(st.head!));
    final parsed = Invite.tryParse(link.toLink('https://k.test'))!;
    expect(parsed.signed, isTrue);
    final invAgain = await SignKeyPair.fromSeed(parsed.inviteSeed!);
    expect(await inviteAnchor(log, invAgain.pk, parsed.entryHash!), 1);

    (st, log) = await append(log, await rosterEntry(st, 'add', b.id, {...b.keys, 'role': 'member', 'inv': invAgain.pk}, signer: b.sign, self: b.sign, invite: invAgain));
    expect(st.ok, isTrue, reason: st.problems.join());
    expect(st.members.keys, containsAll([a.id, b.id]));
    expect(st.members[b.id]!.addedBy, a.id);
    expect((await st.code()).split(' '), hasLength(5));
  });

  test('re-adding a member with the same keys is ignored silently; other keys raise an alarm', () async {
    var (st, log) = await created();
    (st, log) = await append(log, await rosterEntry(st, 'add', a.id, {...b.keys, 'role': 'member'}, signer: a.sign));
    final inv = await SignKeyPair.generate();
    (st, log) = await append(log, await rosterEntry(st, 'invite', a.id, {'ipk': inv.pk, 'uses': 5}, signer: a.sign));
    // b also accepted an invite while already in the circle
    (st, log) = await append(log, await rosterEntry(st, 'add', b.id, {...b.keys, 'role': 'member', 'inv': inv.pk}, signer: b.sign, self: b.sign, invite: inv));
    expect(st.rejected.single.harmless, isTrue);
    expect(st.ok, isTrue);
    expect(st.problems, isEmpty);
    // the roster continues; the new entry takes the duplicate's position
    (st, log) = await append(log, await rosterEntry(st, 'add', a.id, {...c.keys, 'role': 'member'}, signer: a.sign));
    expect(st.members.keys, containsAll([a.id, b.id, c.id]));
    // b's device id with other keys: an attack
    (st, log) = await append(log, await rosterEntry(st, 'add', a.id, {...evil.keys, 'dev': b.id, 'role': 'member'}, signer: a.sign));
    expect(st.ok, isFalse);
    expect(st.members[b.id]!.sig, b.sig);
  });

  test('duplicate add, then another entry at that position: no alarm, same circle code everywhere', () async {
    var (st, log) = await created();
    (st, log) = await append(log, await rosterEntry(st, 'add', a.id, {...b.keys, 'role': 'member'}, signer: a.sign));
    final inv = await SignKeyPair.generate();
    (st, log) = await append(log, await rosterEntry(st, 'invite', a.id, {'ipk': inv.pk, 'uses': 5}, signer: a.sign));
    final dup = await rosterEntry(st, 'add', b.id, {...b.keys, 'role': 'member', 'inv': inv.pk}, signer: b.sign, self: b.sign, invite: inv);
    // b posts a new invite over the rejected entry (same n), then the roster continues
    final inv2 = await SignKeyPair.generate();
    final over = await rosterEntry(st, 'invite', b.id, {'ipk': inv2.pk, 'uses': 1}, signer: b.sign);
    final mid = await verifyRoster(circle, [...log, over]);
    final next = await rosterEntry(mid, 'add', a.id, {...c.keys, 'role': 'member'}, signer: a.sign);
    // server order (duplicate first) and app order (own entries first)
    final server = await verifyRoster(circle, [...log, dup, over, next]);
    final app = await verifyRoster(circle, [...log, over, next, dup]);
    for (final x in [server, app]) {
      expect(x.ok, isTrue, reason: x.problems.join());
      expect(x.rejected.single.harmless, isTrue);
      expect(x.members.keys, containsAll([a.id, b.id, c.id]));
    }
    expect(await server.code(), await app.code());
    // a foreign entry at that position still raises an alarm
    final forged = await rosterEntry(st, 'add', evil.id, {...evil.keys, 'role': 'member'}, signer: evil.sign);
    expect((await verifyRoster(circle, [...log, over, next, forged])).ok, isFalse);
  });

  test('server adds a device by itself: rejected', () async {
    var (st, log) = await created();
    // signed with a key that is not in the roster
    final fake = await rosterEntry(st, 'add', evil.id, {...evil.keys}, signer: evil.sign);
    final (bad, _) = await append(log, fake);
    expect(bad.ok, isFalse);
    expect(bad.members.containsKey(evil.id), isFalse);
    // "on behalf of A", but without A's key
    final forged = RosterEntry(fake.body.replaceFirst('"by":"$dEvil"', '"by":"$dA"'), fake.sigs);
    expect((await append(log, forged)).$1.ok, isFalse);
  });

  test('an altered entry or a broken chain is noticed', () async {
    var (st, log) = await created();
    final inv = await SignKeyPair.generate();
    (st, log) = await append(log, await rosterEntry(st, 'invite', a.id, {'ipk': inv.pk, 'uses': 1}, signer: a.sign));
    // changing uses from 1 to 99 breaks the signature
    final t = RosterEntry(log[1].body.replaceFirst('"uses":1', '"uses":99'), log[1].sigs);
    expect((await verifyRoster(circle, [log[0], t])).ok, isFalse);
    // leaving out an entry breaks the chain
    final next = await rosterEntry(st, 'add', b.id, {...b.keys, 'inv': inv.pk}, signer: b.sign, self: b.sign, invite: inv);
    expect((await verifyRoster(circle, [log[0], next])).ok, isFalse);
  });

  test('an invite cannot be used more often than agreed', () async {
    var (st, log) = await created();
    final inv = await SignKeyPair.generate();
    (st, log) = await append(log, await rosterEntry(st, 'invite', a.id, {'ipk': inv.pk, 'uses': 1}, signer: a.sign));
    (st, log) = await append(log, await rosterEntry(st, 'add', b.id, {...b.keys, 'inv': inv.pk}, signer: b.sign, self: b.sign, invite: inv));
    expect(st.ok, isTrue);
    final (again, _) = await append(log, await rosterEntry(st, 'add', evil.id, {...evil.keys, 'inv': inv.pk}, signer: evil.sign, self: evil.sign, invite: inv));
    expect(again.ok, isFalse);
  });

  test('forged roster with the same invite key: the link does not match it', () async {
    var (st, log) = await created();
    final inv = await SignKeyPair.generate();
    (st, log) = await append(log, await rosterEntry(st, 'invite', a.id, {'ipk': inv.pk}, signer: a.sign));
    final h = entryShortHash(st.head!);
    // the server builds its own roster with the same public invite key
    final empty = await verifyRoster(circle, const []);
    final g = await rosterEntry(empty, 'create', evil.id, {...evil.keys}, signer: evil.sign);
    final fst = await verifyRoster(circle, [g]);
    final fi = await rosterEntry(fst, 'invite', evil.id, {'ipk': inv.pk}, signer: evil.sign);
    final fakeLog = [g, fi];
    expect((await verifyRoster(circle, fakeLog)).ok, isTrue); // valid in itself…
    expect(await inviteAnchor(fakeLog, inv.pk, h), isNull); // …but not the roster from the link
    expect(await inviteAnchor(log, inv.pk, h), 1);
  });

  test('a circle key from the server (or an outsider) is rejected', () async {
    var (st, log) = await created();
    final key = newCircleKey();
    final box = await sealKeyBox(recipientPk: a.box.publicKey, circle: circle, epoch: 2, device: a.id, key: key);
    // signed by A (the creator, who holds epoch 1): fine
    expect(await keyBoxTrusted(st, circle, 2, a.id, box, by: a.id, sig: await signKeyBox(a.sign, circle, 2, a.id, box), localEpoch: 1), isTrue);
    // signed by the server
    expect(await keyBoxTrusted(st, circle, 2, a.id, box, by: evil.id, sig: await signKeyBox(evil.sign, circle, 2, a.id, box)), isFalse);
    // A's name, wrong signature
    expect(await keyBoxTrusted(st, circle, 2, a.id, box, by: a.id, sig: await signKeyBox(evil.sign, circle, 2, a.id, box)), isFalse);
    // without a signature (old server)
    expect(await keyBoxTrusted(st, circle, 2, a.id, box, by: null, sig: null), isFalse);
    // reusing the signature of another box
    final other = await sealKeyBox(recipientPk: a.box.publicKey, circle: circle, epoch: 2, device: a.id, key: key);
    expect(await keyBoxTrusted(st, circle, 2, a.id, other, by: a.id, sig: await signKeyBox(a.sign, circle, 2, a.id, box)), isFalse);
  });

  test('a new circle key only for members in the roster', () async {
    var (st, log) = await created();
    final (bad, _) = await append(log, await rosterEntry(st, 'keys', a.id, {'e': 2, 'to': [a.id, evil.id]}, signer: a.sign));
    expect(bad.ok, isFalse);
    final (good, _) = await append(log, await rosterEntry(st, 'keys', a.id, {'e': 2, 'to': [a.id]}, signer: a.sign));
    expect(good.ok, isTrue);
    expect(good.epoch, 2);
  });

  test('carrying over an old circle: enrolling with proof of the circle key', () async {
    final k3 = newCircleKey();
    final keys = {3: k3};
    var st = await verifyRoster(circle, const []);
    var log = <RosterEntry>[];
    (st, log) = await append(log, await rosterEntry(st, 'enroll', a.id, await enrollFields(circle, a.id, a.boxPk, a.sig, 3, k3), signer: a.sign), keys: keys);
    (st, log) = await append(log, await rosterEntry(st, 'enroll', b.id, await enrollFields(circle, b.id, b.boxPk, b.sig, 3, k3), signer: b.sign), keys: keys);
    expect(st.ok, isTrue, reason: st.problems.join());
    expect(st.members.values.every((m) => m.verified), isTrue);
    expect(st.epoch, 3);

    // the server does not know the circle key: its enrolment fails
    final wrong = await rosterEntry(st, 'enroll', evil.id, await enrollFields(circle, evil.id, evil.boxPk, evil.sig, 3, newCircleKey()), signer: evil.sign);
    expect((await append(log, wrong, keys: keys)).$1.ok, isFalse);

    // a member without the key cannot check it: "unconfirmed", and we send it no key
    final blind = await verifyRoster(circle, log);
    expect(blind.ok, isTrue);
    expect(blind.unverified.map((m) => m.device), containsAll([a.id, b.id]));

    // unless we got the roster through a known member (invite or QR)
    expect((await verifyRoster(circle, log, trustedHead: st.head)).unverified, isEmpty);

    // after a new circle key only that one counts (a departed member knows the old one)
    final k4 = newCircleKey();
    final keys4 = {3: k3, 4: k4};
    (st, log) = await append(log, await rosterEntry(st, 'keys', a.id, {'e': 4, 'to': [a.id, b.id]}, signer: a.sign), keys: keys4);
    final old = await rosterEntry(st, 'enroll', c.id, await enrollFields(circle, c.id, c.boxPk, c.sig, 3, k3), signer: c.sign);
    expect((await append(log, old, keys: keys4)).$1.ok, isFalse);
    // a member that updates later with the new key can still enrol
    final late = await rosterEntry(st, 'enroll', c.id, await enrollFields(circle, c.id, c.boxPk, c.sig, 4, k4), signer: c.sign);
    final (withLate, logLate) = await append(log, late, keys: keys4);
    expect(withLate.ok, isTrue, reason: withLate.problems.join());

    // after a removal the current key no longer counts: the departed member knows it
    final (afterRemove, logRm) = await append(logLate, await rosterEntry(withLate, 'remove', a.id, {'dev': c.id}, signer: a.sign), keys: keys4);
    expect(afterRemove.ok, isTrue);
    final back = await rosterEntry(afterRemove, 'enroll', evil.id, await enrollFields(circle, evil.id, evil.boxPk, evil.sig, 4, k4), signer: evil.sign);
    expect((await append(logRm, back, keys: keys4)).$1.ok, isFalse);
  });

  test('confirming an unconfirmed member with the QR of that device', () async {
    final k = newCircleKey();
    var st = await verifyRoster(circle, const []);
    var log = <RosterEntry>[];
    (st, log) = await append(log, await rosterEntry(st, 'enroll', a.id, await enrollFields(circle, a.id, a.boxPk, a.sig, 1, k), signer: a.sign), keys: {1: k});
    // B enrols, but C (who came later) cannot check that
    (st, log) = await append(log, await rosterEntry(st, 'enroll', b.id, await enrollFields(circle, b.id, b.boxPk, b.sig, 1, k), signer: b.sign), keys: {1: k});
    (st, log) = await append(log, await rosterEntry(st, 'confirm', a.id, {...b.keys}, signer: a.sign), keys: {1: k});
    expect(st.ok, isTrue);
    // confirming wrong keys is impossible
    final wrong = await rosterEntry(st, 'confirm', a.id, {'dev': b.id, 'box': evil.boxPk, 'sig': evil.sig}, signer: a.sign);
    expect((await append(log, wrong, keys: {1: k})).$1.ok, isFalse);
  });

  test('removing and leaving', () async {
    var (st, log) = await created();
    (st, log) = await append(log, await rosterEntry(st, 'add', a.id, {...b.keys}, signer: a.sign));
    (st, log) = await append(log, await rosterEntry(st, 'add', a.id, {...c.keys}, signer: a.sign));
    (st, log) = await append(log, await rosterEntry(st, 'remove', a.id, {'dev': b.id}, signer: a.sign));
    (st, log) = await append(log, await rosterEntry(st, 'remove', c.id, {'dev': c.id}, signer: c.sign));
    expect(st.ok, isTrue, reason: st.problems.join());
    expect(st.members.keys, [a.id]);
    // a departed member can no longer add anyone
    expect((await append(log, await rosterEntry(st, 'add', b.id, {...evil.keys}, signer: b.sign))).$1.ok, isFalse);
    // but its old key boxes stay valid
    expect(st.ever.containsKey(b.id), isTrue);
  });

  test('different rosters give different circle codes (split view)', () async {
    final (st, log) = await created();
    final x = await append(log, await rosterEntry(st, 'add', a.id, {...b.keys}, signer: a.sign));
    expect(x.$1.ok, isTrue, reason: x.$1.problems.join());
    final y = await append(log, await rosterEntry(st, 'add', a.id, {...c.keys}, signer: a.sign));
    expect(await x.$1.code(), isNot(await y.$1.code()));
    expect(x.$1.n, y.$1.n);
  });

  test('QR of a new device and approval with the secret', () async {
    final secret = Uint8List.fromList(List.generate(32, (i) => i));
    final fp = await keyFingerprint(b.boxPk, b.sig);
    final code = DeviceCode(b.id, secret, fp);
    final back = DeviceCode.tryParse(code.toString())!;
    expect(back.device, b.id);
    expect(back.fingerprint, fp);
    // the server swaps the keys: the fingerprint no longer matches
    expect(await keyFingerprint(evil.boxPk, evil.sig), isNot(fp));
    final mac = await approvalMac(secret, circle, 1, 'box', 'hash');
    expect(await approvalMac(secret, circle, 1, 'box', 'hash'), mac);
    expect(await approvalMac(Uint8List(32), circle, 1, 'box', 'hash'), isNot(mac));
    expect(PairingCode.tryParse('kring-pair:abcdefgh.${b64urlEncode(secret)}.$fp')!.fingerprint, fp);
    expect(PairingCode.tryParse('kring-pair:abcdefgh.${b64urlEncode(secret)}')!.fingerprint, isNull);
  });

  test('safety codes', () async {
    final x = await deviceCode(a.sig);
    expect(RegExp(r'^\d{4} \d{4} \d{4}$').hasMatch(x), isTrue);
    expect(await deviceCode(a.sig), x);
    expect(await deviceCode(b.sig), isNot(x));
  });

  group('a forged entry does not lock the roster', () {
    test('skipped and noted; the roster continues with a genuine entry', () async {
      var (st, log) = await created();
      final fake = await rosterEntry(st, 'add', a.id, {...evil.keys}, signer: evil.sign);
      var (bad, withFake) = await append(log, fake);
      expect(bad.members.containsKey(evil.id), isFalse);
      expect(bad.rejected.single.n, 1);
      expect(bad.overruled, [await fake.hash()]);
      expect(bad.head, st.head); // the forged entry does not count

      // a member simply writes on, at the position of the forged entry
      final real = await rosterEntry(bad, 'add', a.id, {...b.keys}, signer: a.sign);
      final (good, _) = await append(withFake, real);
      expect(good.members.keys, containsAll([a.id, b.id]));
      expect(good.members.containsKey(evil.id), isFalse);
      expect(good.n, 1);
      expect(good.head, await real.hash());
      expect(good.entries.map((e) => e.n), [0, 1]);
      expect(good.ok, isFalse); // the attempt stays visible
    });

    test('an entry that builds on a forged entry does not count either', () async {
      var (st, log) = await created();
      final fake = await rosterEntry(st, 'add', a.id, {...evil.keys}, signer: evil.sign);
      final forged = RosterState(circle)
        ..hashes.addAll([...st.hashes, await fake.hash()])
        ..members[evil.id] = RosterMember(device: evil.id, box: evil.boxPk, sig: evil.sig, role: 'admin', addedBy: evil.id, n: 1);
      final child = await rosterEntry(forged, 'add', evil.id, {...c.keys}, signer: evil.sign);
      final out = await verifyRoster(circle, [...log, fake, child]);
      expect(out.n, 0);
      expect(out.rejected, hasLength(2));
      expect(out.members.keys, [a.id]);
    });

    test('garbage does not crash verification', () async {
      final (st, log) = await created();
      final junk = [
        RosterEntry('geen json', const {}),
        RosterEntry('[1,2]', const {}),
        RosterEntry.fromJson(const {'b': 42, 's': 'x'}),
        RosterEntry('{"v":1,"c":"$circle","n":1,"prev":"${st.head}","t":1,"op":"add","by":"$dA","dev":5}', const {}),
      ];
      final out = await verifyRoster(circle, [...log, ...junk]);
      expect(out.members.keys, [a.id]);
      expect(out.rejected, hasLength(4));
      expect(out.head, st.head);
    });

    test('two valid entries at one position: the first wins, the same everywhere', () async {
      final (st, log) = await created();
      final x = await rosterEntry(st, 'add', a.id, {...b.keys}, signer: a.sign);
      final y = await rosterEntry(st, 'add', a.id, {...c.keys}, signer: a.sign);
      final out = await verifyRoster(circle, [...log, x, y]);
      expect(out.members.keys, containsAll([a.id, b.id]));
      expect(out.members.containsKey(c.id), isFalse);
      expect(out.rejected.single.hash, await y.hash());
    });

    test('forged entries before the trusted entry do not count (new member)', () async {
      // the server prepends its own enrolment; the new member cannot check it, but the link identifies the real chain
      final k = newCircleKey();
      var st = await verifyRoster(circle, const []);
      final e0 = await rosterEntry(st, 'enroll', a.id, await enrollFields(circle, a.id, a.boxPk, a.sig, 1, k), signer: a.sign);
      st = await verifyRoster(circle, [e0], keys: {1: k});
      final e1 = await rosterEntry(st, 'invite', a.id, {'ipk': evil.sig}, signer: a.sign);
      final empty = await verifyRoster(circle, const []);
      final fake = await rosterEntry(empty, 'enroll', evil.id, await enrollFields(circle, evil.id, evil.boxPk, evil.sig, 1, newCircleKey()), signer: evil.sign);
      final out = await verifyRoster(circle, [fake, e0, e1], trustedHead: await e1.hash());
      expect(out.members.keys, [a.id]);
      expect(out.members[a.id]!.verified, isTrue);
      expect(out.rejected.single.hash, await fake.hash());
    });
  });

  group('signed messages', () {
    final key = List<int>.filled(32, 7);
    Future<Envelope> sealed(Dev from, Map<String, Object?> payload, {bool sign = true, String? as, int seq = 1}) =>
        CircleCipher(key, signer: sign ? from.sign : null).seal(circle: circle, sender: as ?? from.id, seq: seq, type: 'status', payload: payload);
    final open = CircleCipher(key);

    test('valid with the sender key; the field is invisible to the app', () async {
      final r = await open.openChecked(await sealed(a, {'t': 1, 'b': 77.5, 'naam': 'Zoë é "x"'}), a.sig);
      expect(r.proof, SenderProof.valid);
      expect(r.payload, {'t': 1, 'b': 77.5, 'naam': 'Zoë é "x"'});
    });

    test('a member cannot create messages on behalf of another', () async {
      // B has the circle key, but not A's signing key
      final forged = await sealed(b, {'t': 1, 'la': 52.0}, as: a.id);
      final r = await open.openChecked(forged, a.sig);
      expect(r.proof, SenderProof.invalid);
    });

    test('a signature is bound to this one message', () async {
      final e = await sealed(a, {'t': 1});
      // the same bytes as another message: rejected by the AAD already
      final moved = Envelope(id: e.id, circle: e.circle, sender: e.sender, epoch: e.epoch, seq: e.seq + 1, type: e.type, body: e.body);
      await expectLater(open.openChecked(moved, a.sig), throwsA(anything));
      // a made-up signature in a new message under the same circle key
      final copy = await CircleCipher(key).seal(circle: circle, sender: a.id, seq: 9, type: 'status', payload: {'t': 2, '_s': 'A' * 86});
      expect((await open.openChecked(copy, a.sig)).proof, SenderProof.invalid);
    });

    test('an older app without a signature and an unknown key are recognised', () async {
      expect((await open.openChecked(await sealed(a, {'t': 1}, sign: false), a.sig)).proof, SenderProof.unsigned);
      expect((await open.openChecked(await sealed(a, {'t': 1}), null)).proof, SenderProof.unknownKey);
    });

    test('an empty message and plain open keep working', () async {
      final e = await sealed(a, {});
      expect((await open.openChecked(e, a.sig)).proof, SenderProof.valid);
      expect(await open.open(e), isEmpty);
    });
  });
}
