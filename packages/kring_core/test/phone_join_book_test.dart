// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// A device brought in by an unproven phone via the number (its own add or its own invite) is unproven
// on that phone's clock and never vouches, until the chain runs through a member that vouches. Every way a device can
// come in is covered: a second phone, a watch, a web dashboard, an invite, a chain of such devices.
import 'dart:convert';
import 'dart:io';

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
  final at = t0.add(const Duration(hours: 1));
  final soon = at.add(const Duration(minutes: 5));
  final dayLater = at.add(const Duration(hours: 25));
  late Dev a, victim, x, y, z;
  late List<RosterEntry> log;
  late RosterState st;

  Future<void> put(String op, Dev by, Map<String, Object?> f, {DateTime? when, SignKeyPair? self, SignKeyPair? invite}) async {
    log = [...log, await rosterEntry(st, op, by.id, f, signer: by.sign, self: self, invite: invite, now: when ?? at)];
    st = await verifyRoster(circle, log);
    expect(st.ok, isTrue, reason: st.problems.join());
  }

  Future<void> simSwap() => put('add', a, {...x.keys, 'role': 'member', 'via': 'phone', 'for': [victim.id]});

  setUp(() async {
    a = await Dev.make('0190a1b2-0000-7000-8000-00000000000a');
    victim = await Dev.make('0190a1b2-0000-7000-8000-00000000000b');
    x = await Dev.make('0190a1b2-0000-7000-8000-0000000000e1');
    y = await Dev.make('0190a1b2-0000-7000-8000-0000000000e2');
    z = await Dev.make('0190a1b2-0000-7000-8000-0000000000e3');
    log = [];
    st = await verifyRoster(circle, const []);
    await put('create', a, {...a.keys, 'role': 'admin'}, when: t0);
    await put('add', a, {...victim.keys, 'role': 'member'}, when: t0);
  });

  test('a watch the unproven phone links to itself is unproven and confirms nobody', () async {
    await simSwap();
    await put('add', x, {...y.keys, 'role': watchRole, 'of': x.id});
    await put('confirm', y, x.keys);
    expect(rosterProven(st, y.id, now: soon), isFalse);
    expect(rosterProven(st, x.id, now: soon), isFalse);
    expect(recentPhoneJoins(st, now: soon).map((j) => j.device), [x.id], reason: 'watches are not listed');
  });

  test('a web dashboard the unproven phone pairs is unproven and its confirm does not count', () async {
    await simSwap();
    await put('add', x, {...y.keys, 'role': 'viewer'});
    await put('confirm', y, x.keys);
    expect(rosterProven(st, x.id, now: soon), isFalse);
    expect(rosterProven(st, y.id, now: soon), isFalse);
    final j = phoneJoinOf(st, y.id)!;
    expect((j.through, j.by, j.at, j.confirmed), (x.id, x.id, at, false));
    expect(recentPhoneJoins(st, now: soon).map((j) => j.device), containsAll([x.id, y.id]), reason: 'the circle sees it too');
  });

  test('a chain of devices (x adds y, y adds z) proves nothing', () async {
    await simSwap();
    await put('add', x, {...y.keys, 'role': 'member'});
    await put('add', y, {...z.keys, 'role': 'member'});
    await put('confirm', z, x.keys);
    await put('confirm', z, y.keys);
    for (final d in [x, y, z]) {
      expect(rosterProven(st, d.id, now: soon), isFalse, reason: d.id);
    }
    expect(phoneJoinOf(st, z.id)!.through, x.id, reason: 'one clock and one root per takeover');
  });

  test('an invite of the unproven phone: every joiner on it is unproven and confirms nobody', () async {
    await simSwap();
    final ik = await SignKeyPair.generate();
    await put('invite', x, {'ipk': ik.pk, 'uses': 2, 'role': 'member', 'exp': at.add(const Duration(hours: 1)).millisecondsSinceEpoch});
    await put('add', y, {...y.keys, 'role': 'member', 'inv': ik.pk}, self: y.sign, invite: ik);
    await put('add', z, {...z.keys, 'role': 'member', 'inv': ik.pk}, self: z.sign, invite: ik);
    await put('confirm', y, z.keys);
    await put('confirm', z, x.keys);
    expect([x, y, z].map((d) => rosterProven(st, d.id, now: soon)), everyElement(isFalse));
  });

  test('a confirm by a member that vouches proves the phone and everything it brought in', () async {
    await simSwap();
    await put('add', x, {...y.keys, 'role': 'member'});
    await put('confirm', victim, x.keys); // "this was me" on the old phone
    expect(rosterProven(st, x.id, now: soon), isTrue);
    expect(rosterProven(st, y.id, now: soon), isTrue, reason: 'the chain now runs through a member that vouches');
    expect(recentPhoneJoins(st, now: soon), isEmpty);
    // from now on what x adds is proven at once, and y vouches
    await put('add', x, {...z.keys, 'role': 'member'});
    expect(phoneJoinOf(st, z.id), isNull);
  });

  test('a member that vouches can confirm the brought-in device directly; then it vouches', () async {
    await simSwap();
    await put('add', x, {...y.keys, 'role': 'member'});
    await put('confirm', a, y.keys); // a scanned y's QR in person
    expect(rosterProven(st, y.id, now: soon), isTrue);
    await put('confirm', y, x.keys);
    expect(rosterProven(st, x.id, now: soon), isTrue);
  });

  test('the day proves brought-in devices on the phone\'s clock, but their confirms still do not count', () async {
    await simSwap();
    final later = at.add(const Duration(hours: 23));
    await put('add', x, {...y.keys, 'role': 'member'}, when: later);
    expect(rosterProven(st, y.id, now: later.add(const Duration(minutes: 1))), isFalse);
    expect(rosterProven(st, y.id, now: dayLater), isTrue, reason: 'no new day per device');
    await put('add', a, {...z.keys, 'role': 'member', 'via': 'phone', 'for': [a.id]}, when: dayLater);
    await put('confirm', y, z.keys, when: dayLater);
    expect(rosterProven(st, z.id, now: dayLater.add(const Duration(minutes: 1))), isFalse);
  });

  test('removed before it was proven: what it brought in is never proven by time', () async {
    await simSwap();
    await put('add', x, {...y.keys, 'role': 'member'});
    await put('remove', victim, {'dev': x.id}); // "this wasn't me"
    expect(rosterProven(st, y.id, now: dayLater), isFalse);
    expect(recentPhoneJoins(st, now: soon).map((j) => j.device), [y.id], reason: 'still shown to the circle');
  });

  test('re-added by a member that vouches: no longer unproven', () async {
    await simSwap();
    await put('add', x, {...y.keys, 'role': 'member'});
    await put('remove', a, {'dev': y.id});
    await put('add', a, {...y.keys, 'role': 'member'});
    expect(phoneJoinOf(st, y.id), isNull);
  });

  test('unchanged: devices brought in by members outside the number are proven at once', () async {
    await put('add', victim, {...y.keys, 'role': watchRole, 'of': victim.id});
    await put('add', a, {...z.keys, 'role': 'viewer'});
    final ik = await SignKeyPair.generate();
    await put('invite', victim, {'ipk': ik.pk, 'uses': 1, 'role': 'member', 'exp': at.add(const Duration(hours: 1)).millisecondsSinceEpoch});
    await put('add', x, {...x.keys, 'role': 'member', 'inv': ik.pk}, self: x.sign, invite: ik);
    for (final d in [y, z, x]) {
      expect(phoneJoinOf(st, d.id), isNull);
      expect(rosterProven(st, d.id, now: soon), isTrue);
    }
  });

  group('existing rosters keep the same phone joins (compatibility)', () {
    final books = <String, (String, List<Object?>, Map<String, Object?>)>{};
    final pre = jsonDecode(File('test/fixtures/roster_book_v0.json').readAsStringSync()) as Map<String, dynamic>;
    books['pre-HT'] = (pre['circle'] as String, pre['entries'] as List, const {});
    final v1 = jsonDecode(File('test/fixtures/roster_books_v1.json').readAsStringSync()) as Map<String, dynamic>;
    for (final e in v1.entries) {
      final f = e.value as Map<String, dynamic>;
      books['v1 ${e.key}'] = ('0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b', f['entries'] as List, (f['keys'] as Map?)?.cast<String, Object?>() ?? const {});
    }
    final web = jsonDecode(File('../../web/test/roster-fixture.json').readAsStringSync()) as Map<String, dynamic>;
    books['web'] = (web['circle'] as String, web['entries'] as List, const {});
    for (final b in books.entries) {
      test('${b.key}: only devices admitted via the number count as phone joins, and a day later all are proven', () async {
        final (c, raw, k) = b.value;
        final entries = [for (final e in raw) RosterEntry.fromJson((e as Map).cast<String, Object?>())];
        final st = await verifyRoster(c, entries, keys: {for (final e in k.entries) int.parse(e.key): b64urlDecode(e.value as String)});
        final viaPhone = {for (final e in st.entries) if (e.op == 'add' && e.b['via'] == 'phone') e.b['dev']};
        for (final d in st.members.keys) {
          final j = phoneJoinOf(st, d);
          expect(j == null || viaPhone.contains(d), isTrue, reason: '$d is newly unproven');
          expect(j?.through, isNull, reason: d);
          expect(rosterProven(st, d, now: DateTime.fromMillisecondsSinceEpoch(st.lastT).add(const Duration(hours: 25))), isTrue, reason: d);
        }
      });
    }
  });
}
