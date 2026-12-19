// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Keys and phone joins. Each test pins a fixed attack and fails if it works again.
// - A phone admitted via the number (unproven) admits a second device itself, directly or with its own
//   invite. That device counts as proven at once and its confirm proves the first phone: the 24-hour safety net for
//   phones admitted via the number is bypassed with only a SIM swap.
// - The `e` of a signed `invite` entry is not bounded by the roster. A member (later removed), or an app that
//   took a server label of 2,000,000 into its own invite, moves everyone's epoch-1 key up to that label: it stays the
//   sending key after every real rotation (a removed member keeps reading) and history under epoch 1 becomes unreadable.
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a77';

class Dev {
  Dev(this.id, this.sign, this.box);
  final String id;
  final SignKeyPair sign;
  final DeviceKeyPair box;
  Map<String, Object?> get keys => {'dev': id, 'box': b64urlEncode(box.publicKey), 'sig': sign.pk};
  static Future<Dev> make(String id) async => Dev(id, await SignKeyPair.generate(), await DeviceKeyPair.generate());
}

void main() {
  final t0 = DateTime(2026, 12, 15, 10);
  late Dev a, victim, x, y;
  late List<RosterEntry> log;
  late RosterState st;

  Future<void> put(String op, Dev by, Map<String, Object?> f, DateTime at, {SignKeyPair? self, SignKeyPair? invite}) async {
    log = [...log, await rosterEntry(st, op, by.id, f, signer: by.sign, self: self, invite: invite, now: at)];
    st = await verifyRoster(circle, log);
    expect(st.ok, isTrue, reason: st.problems.join());
  }

  setUp(() async {
    a = await Dev.make('0190a1b2-0000-7000-8000-00000000000a');
    victim = await Dev.make('0190a1b2-0000-7000-8000-00000000000b');
    x = await Dev.make('0190a1b2-0000-7000-8000-0000000000e1');
    y = await Dev.make('0190a1b2-0000-7000-8000-0000000000e2');
    log = [];
    st = await verifyRoster(circle, const []);
    await put('create', a, {...a.keys, 'role': 'admin'}, t0);
    await put('add', a, {...victim.keys, 'role': 'member'}, t0);
  });

  group('an unproven phone via the number cannot vouch through a device it admitted itself', () {
    test('direct add by the unproven phone, then a confirm back', () async {
      final at = t0.add(const Duration(hours: 1));
      // SIM swap: x is auto-admitted for the victim's number
      await put('add', a, {...x.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]}, at);
      // x admits y as "a new device" (any client can write this entry), y confirms x
      await put('add', x, {...y.keys, 'role': 'member'}, at);
      await put('confirm', y, x.keys, at);
      final soon = at.add(const Duration(minutes: 5));
      expect(rosterProven(st, y.id, now: soon), isFalse, reason: 'admitted by an unproven phone');
      expect(rosterProven(st, x.id, now: soon), isFalse, reason: 'confirmed by a device it admitted itself');
      expect(recentPhoneJoins(st, now: soon).map((j) => j.device), contains(x.id));
    });

    test('invite made by the unproven phone, then a confirm back', () async {
      final at = t0.add(const Duration(hours: 1));
      await put('add', a, {...x.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]}, at);
      final ik = await SignKeyPair.generate();
      await put('invite', x, {'ipk': ik.pk, 'uses': 1, 'role': 'member', 'exp': at.add(const Duration(hours: 1)).millisecondsSinceEpoch}, at);
      await put('add', y, {...y.keys, 'role': 'member', 'inv': ik.pk}, at, self: y.sign, invite: ik);
      await put('confirm', y, x.keys, at);
      final soon = at.add(const Duration(minutes: 5));
      expect(rosterProven(st, y.id, now: soon), isFalse, reason: 'joined on an invite of an unproven phone');
      expect(rosterProven(st, x.id, now: soon), isFalse);
    });
  });

  group('an invite entry cannot move a key above the epochs the roster vouches for', () {
    test('a member names epoch 2,000,000 for the epoch-1 key', () async {
      final k1 = List<int>.generate(32, (i) => i + 1);
      await put('invite', victim, {'ipk': (await SignKeyPair.generate()).pk, 'uses': 1, 'role': 'member', 'e': 2000000, 'kc': await keyCommitment(circle, 2000000, k1)}, t0);
      expect(st.epoch, 0, reason: 'precondition: no keys entry yet, the create holds epoch 1');
      // every app relabels the shared epoch-1 key: history under 1 is lost, the key stays the sending key forever
      expect(await epochRelabels(st, {1: k1}), isEmpty);
    });

    test('also after a rotation: the old key never jumps over the newer one', () async {
      final k1 = List<int>.generate(32, (i) => i + 1), k2 = List<int>.generate(32, (i) => i + 2);
      await put('invite', victim, {'ipk': (await SignKeyPair.generate()).pk, 'uses': 1, 'role': 'member', 'e': 2000000, 'kc': await keyCommitment(circle, 2000000, k1)}, t0);
      await put('keys', a, {'e': 2, 'to': [a.id, victim.id], 'kc': await keyCommitment(circle, 2, k2)}, t0);
      final moves = await epochRelabels(st, {1: k1, 2: k2});
      expect(moves[1] == null || moves[1]! <= 2, isTrue, reason: 'k1 at 2,000,000 would be the sending key over k2: $moves');
    });
  });
}
