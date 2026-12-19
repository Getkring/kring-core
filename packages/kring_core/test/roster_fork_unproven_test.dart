// SPDX-License-Identifier: FSL-1.1-ALv2
// Copyright 2026 GetKring.com. Use is subject to LICENSE.md; competing use is not permitted.
// Forks shown to a reinstalled device, changes by a phone that is not proven yet, late entries by former members and
// bodies with lone surrogates: each attack must fail, while the honest variant keeps working.
import 'dart:convert';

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

/// A roster built entry by entry, as devices would write it.
class Log {
  var entries = <RosterEntry>[];
  late RosterState st;
  Future<void> start() async => st = await verifyRoster(circle, const []);
  Future<RosterEntry> put(String op, Dev by, Map<String, Object?> f, {DateTime? now}) async {
    final e = await rosterEntry(st, op, by.id, f, signer: by.sign, now: now);
    entries = [...entries, e];
    st = await verifyRoster(circle, entries);
    return e;
  }
}

void main() {
  final t0 = DateTime(2026, 11, 12, 10);

  group('a phone admitted via the number, not proven yet', () {
    late Dev mom, dad, srv;
    late Log log;
    setUp(() async {
      mom = await Dev.make('0190a1b2-0000-7000-8000-00000000000a');
      dad = await Dev.make('0190a1b2-0000-7000-8000-00000000000b');
      srv = await Dev.make('0190a1b2-0000-7000-8000-0000000000ee'); // a server-made "new phone of dad"
      log = Log();
      await log.start();
      await log.put('create', mom, {...mom.keys, 'role': 'admin'}, now: t0);
      await log.put('add', mom, {...dad.keys, 'role': 'admin'}, now: t0);
      // mom's app admits the server's request automatically (same number as dad)
      await log.put('add', mom, {...srv.keys, 'role': 'member', 'via': 'phone', 'for': [dad.id]}, now: t0);
    });

    test('its removal of the owner and its circle key are flagged, and no app takes its key', () async {
      await log.put('remove', srv, {'dev': dad.id}, now: t0);
      await log.put('keys', srv, {'e': 7, 'to': [mom.id, srv.id]}, now: t0);
      final now = t0.add(const Duration(minutes: 5));
      // the roster reads the same for every app version (old apps apply it too, so it must stay in the chain) ...
      expect(log.st.ok, isTrue);
      expect(log.st.members.containsKey(dad.id), isFalse);
      // ... but both entries are recognised as made by an unproven phone
      final acts = unprovenActs(log.st, now: now);
      expect([for (final a in acts) a.op], ['remove', 'keys']);
      expect(acts.first.dev, dad.id);
      expect(acts.last.epoch, 7);
      // the key box is protocol-valid, but comes from an unproven device: refused
      const box = 'x';
      final sig = await signKeyBox(srv.sign, circle, 7, mom.id, box);
      expect(await keyBoxTrusted(log.st, circle, 7, mom.id, box, by: srv.id, sig: sig), isTrue);
      expect(keyBoxFromUnproven(log.st, 7, srv.id, now: now), isTrue);
      // a day later the phone is proven, yet the key it wrote while unproven stays refused
      expect(keyBoxFromUnproven(log.st, 7, srv.id, now: now.add(const Duration(days: 2))), isTrue);
    });

    test('dating the entries a day ahead does not make the phone look proven', () async {
      final later = t0.add(const Duration(hours: 25));
      await log.put('remove', srv, {'dev': dad.id}, now: later);
      expect(unprovenActs(log.st, now: t0.add(const Duration(minutes: 1))).single.op, 'remove');
    });

    test('after a confirm by a member that vouches, or after a day, its changes are ordinary', () async {
      await log.put('confirm', mom, srv.keys, now: t0);
      await log.put('keys', srv, {'e': 7, 'to': [mom.id, dad.id, srv.id]}, now: t0);
      expect(unprovenActs(log.st, now: t0), isEmpty);
      expect(keyBoxFromUnproven(log.st, 7, srv.id, now: t0), isFalse);

      final day = Log();
      await day.start();
      day.entries = [...log.entries.take(3)];
      day.st = await verifyRoster(circle, day.entries);
      await day.put('keys', srv, {'e': 7, 'to': [mom.id, dad.id, srv.id]}, now: t0.add(const Duration(hours: 25)));
      expect(unprovenActs(day.st, now: t0.add(const Duration(hours: 26))), isEmpty);
    });

    test('removing a web dashboard it paired itself is no alarm', () async {
      final web = await Dev.make('0190a1b2-0000-7000-8000-0000000000c0');
      await log.put('add', srv, {...web.keys, 'role': 'viewer'}, now: t0);
      await log.put('remove', srv, {'dev': web.id}, now: t0);
      expect(unprovenActs(log.st, now: t0), isEmpty);
    });
  });

  group('a reinstalled device without a roster of its own', () {
    late Dev a, d, f;
    late Log genuine;
    late RosterState forkPoint;
    late List<RosterEntry> forkLog;
    final k1 = newCircleKey(), k2 = newCircleKey();

    setUp(() async {
      a = await Dev.make('0190a1b2-0000-7000-8000-00000000000a');
      d = await Dev.make('0190a1b2-0000-7000-8000-00000000000d'); // reinstalls from its backup
      f = await Dev.make('0190a1b2-0000-7000-8000-00000000000f'); // removed, colludes with the server
      genuine = Log();
      await genuine.start();
      await genuine.put('create', a, {...a.keys, 'role': 'admin'}, now: t0);
      await genuine.put('add', a, {...d.keys, 'role': 'member'}, now: t0);
      await genuine.put('add', a, {...f.keys, 'role': 'member'}, now: t0);
      // d writes an entry itself, so the chain up to here carries its own signature
      await genuine.put('keys', d, {'e': 1, 'to': [a.id, f.id], 'kc': await keyCommitment(circle, 1, k1)}, now: t0);
      forkPoint = genuine.st;
      forkLog = [...genuine.entries];
      await genuine.put('remove', a, {'dev': f.id}, now: t0);
    });

    test('a fork from before the removal does not anchor on its own old entry', () async {
      await genuine.put('keys', a, {'e': 2, 'to': [d.id], 'kc': await keyCommitment(circle, 2, k2)}, now: t0);
      // the server withholds the removal; f writes the next key and even copies the commitment of epoch 2
      final copied = await rosterEntry(forkPoint, 'keys', f.id, {'e': 2, 'to': [a.id, d.id], 'kc': await keyCommitment(circle, 2, k2)}, signer: f.sign, now: t0);
      final at = await verifyRoster(circle, [...forkLog, copied]);
      final fe = await rosterEntry(at, 'keys', f.id, {'e': 1000, 'to': [a.id, d.id]}, signer: f.sign, now: t0);
      for (final fork in [await verifyRoster(circle, [...forkLog, fe]), await verifyRoster(circle, [...forkLog, copied, fe])]) {
        expect(fork.members.containsKey(f.id), isTrue);
        // without a limit (a device that keeps its roster) the own entry anchors, as before
        expect(await rosterAnchored(fork, device: d.id, sigPk: d.sign.pk), isTrue);
        // with the newest key from the backup (epoch 2) it does not: the fork never reached epoch 2 at d's entry
        expect(await rosterAnchored(fork, device: d.id, sigPk: d.sign.pk, newest: 2), isFalse);
        expect(await commitmentAnchor(fork, {1: k1, 2: k2}, newest: 2), isNull);
      }
    });

    test('a key anchor under an older key, which the removed member also holds, does not anchor', () async {
      await genuine.put('keys', a, {'e': 2, 'to': [d.id], 'kc': await keyCommitment(circle, 2, k2)}, now: t0);
      final at = await verifyRoster(circle, forkLog);
      final fe = await rosterEntry(at, 'keys', f.id, {'e': 1000, 'to': [a.id, d.id], 'ka': await keyAnchors(at, f.id, 1000, {1: k1})}, signer: f.sign, now: t0);
      final fork = await verifyRoster(circle, [...forkLog, fe]);
      expect(await commitmentAnchor(fork, {1: k1, 2: k2}), isNotNull, reason: 'without a limit the old key anchors');
      expect(await commitmentAnchor(fork, {1: k1, 2: k2}, newest: 2), isNull);
    });

    test('the genuine roster still anchors by the key anchor of the newest key', () async {
      await genuine.put('keys', a, {'e': 2, 'to': [d.id], 'kc': await keyCommitment(circle, 2, k2), 'ka': await keyAnchors(genuine.st, a.id, 2, {1: k1, 2: k2})}, now: t0);
      final st = genuine.st;
      expect(await rosterAnchored(st, device: d.id, sigPk: d.sign.pk, newest: 2), isFalse);
      expect(await commitmentAnchor(st, {2: k2}, newest: 2), await genuine.entries.last.hash());
    });

    test('an own entry at or after the newest key still anchors', () async {
      await genuine.put('keys', a, {'e': 2, 'to': [d.id], 'kc': await keyCommitment(circle, 2, k2)}, now: t0);
      await genuine.put('confirm', d, {...d.keys, 'seal': true}, now: t0);
      expect(await rosterAnchored(genuine.st, device: d.id, sigPk: d.sign.pk, newest: 2), isTrue);
    });
  });

  test('a removed member\'s entry at a taken position is an alarm, not a harmless duplicate', () async {
    final a = await Dev.make('0190a1b2-0000-7000-8000-00000000000a');
    final f = await Dev.make('0190a1b2-0000-7000-8000-00000000000f');
    final log = Log();
    await log.start();
    await log.put('create', a, {...a.keys, 'role': 'admin'}, now: t0);
    await log.put('add', a, {...f.keys, 'role': 'member'}, now: t0);
    final before = log.st;
    await log.put('remove', a, {'dev': f.id}, now: t0);
    final x = await rosterEntry(before, 'remove', f.id, {'dev': a.id}, signer: f.sign, now: t0);
    final st = await verifyRoster(circle, [...log.entries, x]);
    expect(st.rejected.single.harmless, isFalse);
    expect(st.ok, isFalse);
    // a late re-add with the same keys stays harmless
    final again = await rosterEntry(before, 'add', a.id, {...f.keys, 'role': 'member'}, signer: a.sign, now: t0);
    final st2 = await verifyRoster(circle, [...log.entries, again]);
    expect(st2.rejected.single.harmless, isTrue);
  });

  test('a body with a lone surrogate is rejected, the variant that was signed still counts', () async {
    final a = await Dev.make('0190a1b2-0000-7000-8000-00000000000a');
    final st0 = await verifyRoster(circle, const []);
    final e = await rosterEntry(st0, 'create', a.id, {...a.keys, 'role': 'admin', 'x': '�'}, signer: a.sign, now: t0);
    final forged = RosterEntry(e.body.replaceAll('�', '\uD800'), e.sigs);
    // same signed bytes: the signature alone cannot tell them apart
    expect(await forged.hash(), await e.hash());
    expect(hasLoneSurrogate(forged.body), isTrue);
    expect(hasLoneSurrogate(e.body), isFalse);
    final bad = await verifyRoster(circle, [forged]);
    expect(bad.hashes, isEmpty);
    expect(bad.rejected.single.reason, RosterReject.incomplete);
    final both = await verifyRoster(circle, [forged, e]);
    expect(both.hashes, [await e.hash()]);
    expect(both.members.containsKey(a.id), isTrue);
    // escaped in the JSON text: no collision, but the decoded field is just as ambiguous
    final escaped = await rosterEntry(st0, 'create', a.id, {...a.keys, 'role': 'admin', 'x': '\uD800'}, signer: a.sign, now: t0);
    expect(escaped.body.contains(r'\ud800'), isTrue);
    expect((await verifyRoster(circle, [escaped])).hashes, isEmpty);
    // a proper pair is fine
    expect(hasLoneSurrogate(jsonEncode({'x': '\u{1F600}'})), isFalse);
  });
}
