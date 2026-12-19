// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Number-takeover safety net: a phone joining via the phone number gets old history only after 24 hours or a
// member's confirmation, as recorded in the signed roster.
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';

class Dev {
  Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final DeviceKeyPair box;
  Map<String, Object?> get keys => {'dev': id, 'box': b64urlEncode(box.publicKey), 'sig': sign.pk};
  static Future<Dev> make(String id) async => Dev(id, await SignKeyPair.generate(), await DeviceKeyPair.generate());
}

void main() {
  late Dev a, w, n, inv;
  late List<RosterEntry> log;
  late RosterState st;
  final t0 = DateTime(2026, 11, 12, 10);

  Future<void> add(RosterEntry e) async {
    log = [...log, e];
    st = await verifyRoster(circle, log);
    expect(st.ok, isTrue, reason: st.problems.join());
  }

  setUp(() async {
    a = await Dev.make('0190a1b2-0000-7000-8000-00000000000a');
    w = await Dev.make('0190a1b2-0000-7000-8000-00000000000b');
    n = await Dev.make('0190a1b2-0000-7000-8000-00000000000c');
    inv = await Dev.make('0190a1b2-0000-7000-8000-00000000000d');
    log = [];
    st = await verifyRoster(circle, const []);
    await add(await rosterEntry(st, 'create', a.id, {...a.keys, 'role': 'admin'}, signer: a.sign, now: t0));
    await add(await rosterEntry(st, 'add', a.id, {...w.keys, 'role': 'member'}, signer: a.sign, now: t0));
  });

  test('regular member (invite, founder): always proven, never listed', () async {
    expect(rosterProven(st, a.id, now: t0), isTrue);
    expect(rosterProven(st, w.id, now: t0), isTrue);
    expect(recentPhoneJoins(st, now: t0), isEmpty);
  });

  test('new phone via the phone number: old history only after 24 hours', () async {
    final at = t0.add(const Duration(hours: 1));
    await add(await rosterEntry(st, 'add', w.id, {...n.keys, 'role': 'member', 'via': 'phone'}, signer: w.sign, now: at));
    expect(rosterProven(st, n.id, now: at.add(const Duration(hours: 1))), isFalse);
    expect(rosterProven(st, n.id, now: at.add(const Duration(hours: 23, minutes: 59))), isFalse);
    expect(rosterProven(st, n.id, now: at.add(const Duration(hours: 24))), isTrue);
    // the circle sees it for a week, along with who let it in
    final j = recentPhoneJoins(st, now: at.add(const Duration(days: 2)));
    expect([j.single.device, j.single.by, j.single.at], [n.id, w.id, at]);
    expect(recentPhoneJoins(st, now: at.add(const Duration(days: 7))), isEmpty);
  });

  test('confirmed by a member ("this was me" from the old phone): proven at once, unlisted', () async {
    await add(await rosterEntry(st, 'add', w.id, {...n.keys, 'role': 'member', 'via': 'phone'}, signer: w.sign, now: t0));
    await add(await rosterEntry(st, 'confirm', a.id, n.keys, signer: a.sign, now: t0));
    expect(rosterProven(st, n.id, now: t0), isTrue);
    expect(recentPhoneJoins(st, now: t0), isEmpty);
  });

  test('a confirmation by someone outside the circle does not count', () async {
    await add(await rosterEntry(st, 'add', w.id, {...n.keys, 'role': 'member', 'via': 'phone'}, signer: w.sign, now: t0));
    log = [...log, await rosterEntry(st, 'confirm', inv.id, n.keys, signer: inv.sign, now: t0)];
    st = await verifyRoster(circle, log);
    expect(st.ok, isFalse, reason: 'a forged entry is visible');
    expect(rosterProven(st, n.id, now: t0), isFalse);
    expect(recentPhoneJoins(st, now: t0).single.device, n.id);
  });

  test('removed: unlisted; rejoining via the phone number waits again', () async {
    await add(await rosterEntry(st, 'add', w.id, {...n.keys, 'role': 'member', 'via': 'phone'}, signer: w.sign, now: t0));
    await add(await rosterEntry(st, 'confirm', a.id, n.keys, signer: a.sign, now: t0));
    await add(await rosterEntry(st, 'remove', w.id, {'dev': n.id}, signer: w.sign, now: t0));
    expect(recentPhoneJoins(st, now: t0), isEmpty);
    final later = t0.add(const Duration(days: 3));
    await add(await rosterEntry(st, 'add', a.id, {...n.keys, 'role': 'member', 'via': 'phone'}, signer: a.sign, now: later));
    expect(rosterProven(st, n.id, now: later), isFalse, reason: 'the old confirmation no longer counts');
  });

  group('who may confirm a phone admitted via the number', () {
    late Dev x, y, z;
    setUp(() async {
      x = await Dev.make('0190a1b2-0000-7000-8000-0000000000e1');
      y = await Dev.make('0190a1b2-0000-7000-8000-0000000000e2');
      z = await Dev.make('0190a1b2-0000-7000-8000-0000000000e3');
    });
    Future<void> phone(Dev d, DateTime at) => rosterEntry(st, 'add', a.id, {...d.keys, 'role': 'member', 'via': 'phone'}, signer: a.sign, now: at).then(add);
    Future<void> confirm(Dev by, Dev d, DateTime at) => rosterEntry(st, 'confirm', by.id, d.keys, signer: by.sign, now: at).then(add);
    final soon = t0.add(const Duration(minutes: 5));

    test('a chain back to a member outside the number counts: a → x → y → z', () async {
      for (final d in [x, y, z]) {
        await phone(d, t0);
      }
      await confirm(a, x, t0);
      await confirm(x, y, t0);
      await confirm(y, z, t0);
      for (final d in [x, y, z]) {
        expect(rosterProven(st, d.id, now: soon), isTrue, reason: d.id);
      }
      expect(recentPhoneJoins(st, now: soon), isEmpty);
    });

    test('a confirmation given before the confirmer was itself confirmed does not count later', () async {
      await phone(x, t0);
      await phone(y, t0);
      await confirm(x, y, t0);
      await confirm(a, x, t0);
      expect(rosterProven(st, x.id, now: soon), isTrue);
      expect(rosterProven(st, y.id, now: soon), isFalse, reason: 'x was unproven when it confirmed y');
      // a fresh confirmation by x now counts
      await confirm(x, y, t0);
      expect(rosterProven(st, y.id, now: soon), isTrue);
    });

    test('a ring of phones via the number proves nobody', () async {
      for (final d in [x, y, z]) {
        await phone(d, t0);
      }
      await confirm(x, y, t0);
      await confirm(y, z, t0);
      await confirm(z, x, t0);
      for (final d in [x, y, z]) {
        expect(rosterProven(st, d.id, now: soon), isFalse, reason: d.id);
      }
      expect(recentPhoneJoins(st, now: soon).map((j) => j.device), unorderedEquals([x.id, y.id, z.id]));
    });

    test('a phone proven by waiting a day still does not vouch for another phone', () async {
      await phone(x, t0);
      final later = t0.add(const Duration(days: 2));
      await phone(y, later);
      await confirm(x, y, later);
      expect(rosterProven(st, x.id, now: later), isTrue, reason: 'a day in the circle');
      expect(rosterProven(st, y.id, now: later.add(const Duration(minutes: 5))), isFalse);
    });

    test('re-admitted via the number: an earlier confirmation of that device no longer vouches', () async {
      await phone(x, t0);
      await confirm(a, x, t0);
      await add(await rosterEntry(st, 'remove', a.id, {'dev': x.id}, signer: a.sign, now: t0));
      await phone(x, t0);
      await phone(y, t0);
      await confirm(x, y, t0);
      expect(rosterProven(st, x.id, now: soon), isFalse);
      expect(rosterProven(st, y.id, now: soon), isFalse);
    });
  });
}
