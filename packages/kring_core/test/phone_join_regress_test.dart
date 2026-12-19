// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Two phones admitted via the same (taken-over) phone number confirm each
// other. phoneJoinOf (phone_join.dart:40) only rejects a self-confirm and a watch; a confirm by another phone that is
// itself still unproven counts. Both are then "proven" at once: old history via Keys._backfill, vault escrow allowed,
// "was this you?" and the week-long notice gone. Pins the fix: such a confirm does not count.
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
  final t0 = DateTime(2026, 12, 15, 10);

  test('two unproven phones via the number cannot prove each other', () async {
    final a = await Dev.make('0190a1b2-0000-7000-8000-00000000000a');
    final victim = await Dev.make('0190a1b2-0000-7000-8000-00000000000b');
    final x = await Dev.make('0190a1b2-0000-7000-8000-0000000000e1');
    final y = await Dev.make('0190a1b2-0000-7000-8000-0000000000e2');
    var log = <RosterEntry>[];
    var st = await verifyRoster(circle, const []);
    Future<void> put(String op, Dev by, Map<String, Object?> f, DateTime at) async {
      log = [...log, await rosterEntry(st, op, by.id, f, signer: by.sign, now: at)];
      st = await verifyRoster(circle, log);
      expect(st.ok, isTrue, reason: st.problems.join());
    }

    await put('create', a, {...a.keys, 'role': 'admin'}, t0);
    await put('add', a, {...victim.keys, 'role': 'member'}, t0);
    // attacker took over the victim's number: two new phones, each auto-admitted by a's app (Kring.autoApprove)
    final at = t0.add(const Duration(hours: 1));
    await put('add', a, {...x.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]}, at);
    await put('add', a, {...y.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]}, at);
    expect(rosterProven(st, x.id, now: at), isFalse, reason: 'precondition');
    // they confirm each other (any client can write a valid confirm: author verified, keys match)
    await put('confirm', y, x.keys, at);
    await put('confirm', x, y.keys, at);
    final soon = at.add(const Duration(minutes: 5));
    expect(rosterProven(st, x.id, now: soon), isFalse, reason: 'confirmed by another unproven phone');
    expect(rosterProven(st, y.id, now: soon), isFalse);
    expect(recentPhoneJoins(st, now: soon).map((j) => j.device), containsAll([x.id, y.id]), reason: 'hidden from the circle notice');
  });
}
