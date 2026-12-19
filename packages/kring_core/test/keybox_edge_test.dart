// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Key epochs:
// - The epoch of a `keys` entry has no upper bound in the roster. One member (shortly before it is removed)
//   writes `keys` with e = 2,000,000 without rotating on the server. Every honest device then picks
//   nextEpoch = 2,000,001, which an honest server refuses (it accepts only its own epoch + 1), and the roster refuses
//   any `keys` entry at or below 2,000,000. After the removal no rotation can ever be recorded: the removed member
//   keeps reading with the server (the same blockade as an unbounded `invite` epoch, through another entry).
//   The roster cannot know the server's epoch, so the bound lives on the server (POST roster refuses a `keys` entry
//   above circles.key_epoch). This test pins the roster side of the attack: if
//   it starts failing, the roster or nextEpoch defends itself too and the server-side bound is no longer the only defence.
import 'package:kring_core/kring_core.dart';
import 'package:test/test.dart';

const circle = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a78';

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
  late Dev a, b, m;
  late List<RosterEntry> log;
  late RosterState st;

  Future<RosterState> put(String op, Dev by, Map<String, Object?> f, {bool check = true}) async {
    final next = [...log, await rosterEntry(st, op, by.id, f, signer: by.sign, now: t0)];
    final s = await verifyRoster(circle, next);
    if (check) {
      expect(s.ok, isTrue, reason: s.problems.join());
      log = next;
      st = s;
    }
    return s;
  }

  setUp(() async {
    a = await Dev.make('0190a1b2-0000-7000-8000-00000000001a');
    b = await Dev.make('0190a1b2-0000-7000-8000-00000000001b');
    m = await Dev.make('0190a1b2-0000-7000-8000-00000000001c');
    log = [];
    st = await verifyRoster(circle, const []);
    await put('create', a, {...a.keys, 'role': 'admin'});
    await put('add', a, {...b.keys, 'role': 'member'});
    await put('add', a, {...m.keys, 'role': 'member'});
    await put('keys', a, {'e': 2, 'to': [a.id, b.id, m.id], 'kc': await keyCommitment(circle, 2, List.filled(32, 2))});
  });

  test('the roster alone lets one `keys` entry far above the server epoch block every later rotation', () async {
    // server epoch is 2; m writes a roster-only `keys` entry for 2,000,000 (nobody needs a box for it), then is removed
    await put('keys', m, {'e': 2000000, 'to': <String>[], 'kc': await keyCommitment(circle, 2000000, List.filled(32, 9))});
    await put('remove', a, {'dev': m.id});
    expect(st.rekeyPending, isTrue, reason: 'precondition: the removal needs a new key');
    // an honest device picks its next epoch; an honest server accepts only 2 + 1
    final next = nextEpoch(server: 2, roster: st, local: const [1, 2]);
    expect(next, 2000001, reason: 'an honest server refuses this (epoch_conflict): hence the server bound');
    // and the rotation the server accepts must be recordable in the roster
    final after = await put('keys', a, {'e': 3, 'to': [a.id, b.id], 'kc': await keyCommitment(circle, 3, List.filled(32, 3))}, check: false);
    expect(after.ok, isFalse, reason: 'the roster refuses the real rotation at 3');
  });
}
