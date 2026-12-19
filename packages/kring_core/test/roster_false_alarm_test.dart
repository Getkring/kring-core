// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// False alarm for a new member (app 0.40.37): an old fork of length 1 in which an existing member re-added itself
// with exactly the same keys was harmless for existing members ('duplicate') but an alarm for anyone joining later
// with an invite as trusted head ('not_inviters_book'). The shape of the real chain, rebuilt with fictional devices.
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-00000000fa15';

class Dev {
  Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final DeviceKeyPair box;
  String get sig => sign.pk;
  String get boxPk => b64urlEncode(box.publicKey);
  Map<String, Object?> get keys => {'dev': id, 'box': boxPk, 'sig': sig};
  static Future<Dev> make(int n) async =>
      Dev('0190a1b2-0000-7000-8000-${n.toRadixString(16).padLeft(12, '0')}', await SignKeyPair.generate(), await DeviceKeyPair.generate());
}

/// The chain: A creates, A invites B, B joins, A posts invite I2 (n=3). At n=4 there are two entries: [fork] (built
/// by the test against the state at n=3) and the chain's own entry (an invite by B). The chain then goes on: A invites
/// C (n=5, C's trusted head), C joins (n=6).
class Chain {
  late Dev a, b, c;
  late SignKeyPair i2, i3;
  final log = <RosterEntry>[];
  late RosterState at3;
  late RosterEntry own4, invite5;

  Future<RosterEntry> _put(RosterState st, String op, Dev by, Map<String, Object?> f, {SignKeyPair? self, SignKeyPair? invite}) async {
    final e = await rosterEntry(st, op, by.id, f, signer: by.sign, self: self, invite: invite);
    log.add(e);
    return e;
  }

  Future<RosterState> get st => verifyRoster(circle, log);

  Future<Chain> build() async {
    a = await Dev.make(0xa);
    b = await Dev.make(0xb);
    c = await Dev.make(0xc);
    i2 = await SignKeyPair.generate();
    i3 = await SignKeyPair.generate();
    final i1 = await SignKeyPair.generate();
    await _put(await st, 'create', a, {...a.keys, 'role': 'admin'});
    await _put(await st, 'invite', a, {'ipk': i1.pk, 'uses': 1});
    await _put(await st, 'add', b, {...b.keys, 'role': 'member', 'inv': i1.pk}, self: b.sign, invite: i1);
    await _put(await st, 'invite', a, {'ipk': i2.pk, 'uses': 5});
    at3 = await st;
    own4 = await _put(at3, 'invite', b, {'ipk': (await SignKeyPair.generate()).pk, 'uses': 1});
    invite5 = await _put(await st, 'invite', a, {'ipk': i3.pk, 'uses': 1});
    await _put(await st, 'add', c, {...c.keys, 'role': 'member', 'inv': i3.pk}, self: c.sign, invite: i3);
    return this;
  }

  /// A re-adds itself on invite I2 with exactly its own keys, against the state at n=3 (the real fork's shape).
  Future<RosterEntry> selfReAdd() => rosterEntry(at3, 'add', a.id, {...a.keys, 'role': 'member', 'inv': i2.pk}, signer: a.sign, self: a.sign, invite: i2);

  /// The server's order (both n=4 entries, fork first) and the order an app keeps (own chain first, fork last).
  List<List<RosterEntry>> orders(RosterEntry fork) => [
        [...log.sublist(0, 4), fork, ...log.sublist(4)],
        [...log, fork],
      ];
}

void main() {
  late Chain ch;
  setUp(() async => ch = await Chain().build());

  Future<void> expectVerdict(RosterEntry fork, {required bool harmless}) async {
    final trusted = await ch.invite5.hash();
    for (final entries in ch.orders(fork)) {
      for (final head in [null, trusted]) {
        final st = await verifyRoster(circle, entries, trustedHead: head);
        // the fork never takes effect, whatever the verdict
        expect(st.hashes, hasLength(7));
        expect(st.members.keys.toSet(), {ch.a.id, ch.b.id, ch.c.id});
        expect(st.members[ch.a.id]!.sig, ch.a.sig);
        final r = st.rejected.single;
        expect(r.hash, await fork.hash());
        if (head == null && harmless) expect(r.reason, anyOf(RosterReject.duplicate, RosterReject.badOrder));
        if (head != null) expect(r.reason, RosterReject.notInvitersBook);
        if (head != null || harmless) expect(r.harmless, harmless, reason: 'trustedHead=$head order=${entries.indexOf(fork)}');
      }
    }
  }

  test('the real shape: an old self re-add with the same keys is harmless, also for a new member with a trusted head', () async {
    await expectVerdict(await ch.selfReAdd(), harmless: true);
  });

  test('the same re-add written by another member (not self-signed) is harmless too', () async {
    final e = await rosterEntry(ch.at3, 'add', ch.b.id, {...ch.a.keys, 'role': 'member'}, signer: ch.b.sign);
    await expectVerdict(e, harmless: true);
  });

  group('anything with an effect off the trusted chain stays an alarm for the new member', () {
    test('same member, different keys (key swap)', () async {
      final fresh = await Dev.make(0xa);
      final e = await rosterEntry(ch.at3, 'add', fresh.id, {...fresh.keys, 'role': 'member', 'inv': ch.i2.pk}, signer: fresh.sign, self: fresh.sign, invite: ch.i2);
      await expectVerdict(e, harmless: false);
    });

    test('a different member', () async {
      final d = await Dev.make(0xd);
      final e = await rosterEntry(ch.at3, 'add', d.id, {...d.keys, 'role': 'member', 'inv': ch.i2.pk}, signer: d.sign, self: d.sign, invite: ch.i2);
      final trusted = await ch.invite5.hash();
      for (final entries in ch.orders(e)) {
        final st = await verifyRoster(circle, entries, trustedHead: trusted);
        expect(st.rejected.single.harmless, isFalse);
        expect(st.members.containsKey(d.id), isFalse);
      }
    });

    test('a removal', () async {
      final e = await rosterEntry(ch.at3, 'remove', ch.a.id, {'dev': ch.b.id}, signer: ch.a.sign);
      final trusted = await ch.invite5.hash();
      for (final entries in ch.orders(e)) {
        expect((await verifyRoster(circle, entries, trustedHead: trusted)).rejected.single.harmless, isFalse);
      }
    });

    test('a circle key rotation', () async {
      final e = await rosterEntry(ch.at3, 'keys', ch.a.id, {'e': 2, 'to': [ch.a.id, ch.b.id], 'kc': await keyCommitment(circle, 2, List.filled(32, 7))}, signer: ch.a.sign);
      final trusted = await ch.invite5.hash();
      for (final entries in ch.orders(e)) {
        expect((await verifyRoster(circle, entries, trustedHead: trusted)).rejected.single.harmless, isFalse);
      }
    });

    test('a re-add of a member that only joins later in the trusted chain (not a no-op at that point)', () async {
      final e = await rosterEntry(ch.at3, 'add', ch.a.id, {...ch.c.keys, 'role': 'member'}, signer: ch.a.sign);
      final trusted = await ch.invite5.hash();
      for (final entries in ch.orders(e)) {
        expect((await verifyRoster(circle, entries, trustedHead: trusted)).rejected.single.harmless, isFalse);
      }
    });

    test('a no-op re-add hanging off an off-chain entry is not harmless', () async {
      // the server's own branch: B's invite replaced by an off-chain invite, then a "harmless-looking" re-add on top
      final other = await rosterEntry(ch.at3, 'invite', ch.b.id, {'ipk': (await SignKeyPair.generate()).pk, 'uses': 1}, signer: ch.b.sign);
      final branch = await verifyRoster(circle, [...ch.log.sublist(0, 4), other]);
      final reAdd = await rosterEntry(branch, 'add', ch.b.id, {...ch.a.keys, 'role': 'member'}, signer: ch.b.sign);
      final trusted = await ch.invite5.hash();
      final st = await verifyRoster(circle, [...ch.log, other, reAdd], trustedHead: trusted);
      expect(st.rejected, hasLength(2));
      expect(st.rejected.every((r) => !r.harmless), isTrue);
    });

    test('a forged signature on an otherwise identical re-add', () async {
      final evil = await Dev.make(0xee);
      final e = await rosterEntry(ch.at3, 'add', evil.id, {...ch.a.keys, 'role': 'member'}, signer: evil.sign);
      final trusted = await ch.invite5.hash();
      for (final entries in ch.orders(e)) {
        expect((await verifyRoster(circle, entries, trustedHead: trusted)).rejected.single.harmless, isFalse);
      }
    });
  });

  test('without a trusted head nothing changes: the re-add is the harmless duplicate it always was', () async {
    final st = await verifyRoster(circle, ch.orders(await ch.selfReAdd()).first);
    expect(st.ok, isTrue, reason: st.problems.join());
  });
}
